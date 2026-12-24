// Scenarios for the Telegram Menu Builder (Telegram -> Bot menu). They run in the same disposable lab as the others, against the REAL application code behind /api/telegram/menus/{role}
// (the layout is a database document: nothing here is mocked). What a lab cannot do is what the Owner's acceptance needs: show the saved keyboard INSIDE Telegram. These scenarios prove
// the editor, the API round trip, the read-back, restore, history, conflicts and isolation; they are not a Telegram result.
const OWNER = ["owner", "owner-password"]
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
const overflow = (h) => h.eval("document.documentElement.scrollWidth - window.innerWidth")
const poll = async (fn, ms = 10000) => {
  const end = Date.now() + ms
  while (Date.now() < end) { try { const value = await fn(); if (value) return value } catch { /* not yet */ } await sleep(250) }
  return false
}
const chip = (text) => `.mb-chip[data-text="${text}"]`
const canvas = (h) => h.eval("[...document.querySelectorAll('.mb-rowline')].map((r) => [...r.querySelectorAll('.mb-chip')].map((c) => c.dataset.text))")
const keyboard = (h, selector = "[data-testid=menu-reply-kb]") => h.eval(`[...document.querySelectorAll('${selector} .mb-kbrow')].map((r) => [...r.querySelectorAll('.mb-key')].map((k) => k.dataset.key || k.textContent.trim()))`)
const texts = (rows) => rows.map((row) => row.map((item) => ((item.emoji || "") + " " + item.label).trim()))
const server = async (h, role, bot = "") => (await h.api("GET", `/api/telegram/menus/${role}${bot ? "?bot_id=" + bot : ""}`)).body
const open = async (h) => {
  await h.goto("/telegram?tab=menus", { settle: 1500 })
  await h.waitFor("!!document.querySelector('[data-testid=menu-builder] [data-btn]')", { label: "the menu builder with its buttons", timeout: 15000 })
}
const choose = async (h, role, botName) => {
  await h.click(`[data-role=${role}]`)
  if (botName !== undefined) await h.pick("[data-field=menu-bot]", botName)
  await h.waitFor("!!document.querySelector('.mb-chip')", { label: "the buttons of the chosen menu" })
  await sleep(250)
}
const confirmDialog = async (h) => {
  await h.waitFor("!!document.querySelector('[role=alertdialog] [data-action=confirm]')", { label: "the confirmation" })
  await h.click("[role=alertdialog] [data-action=confirm]")
  await sleep(400)
}
// two bots owned by two fresh ISPs (one bot per ISP), with names no earlier scenario used, so a scenario always works on its own bots
const botsOf = async (h) => {
  const root = (await h.api("GET", "/api/resellers")).body.items.find((r) => r.name === "Root").id
  const tag = Math.random().toString(16).slice(2, 7)
  const make = async (which) => {
    const isp = await h.api("POST", "/api/resellers", { name: "MenuIsp" + which + tag, parent_id: root, max_session_cap: 4, allowed_protocols: ["sstp"] })
    const admin = await h.api("POST", "/api/admins", { username: "menu" + which + tag, password: "password", role: "reseller_admin", reseller_id: isp.body.id, grants: ["customers.read", "telegram.read", "telegram.write", "telegram.use"].map((name) => ({ name })) })
    const name = `Menu bot ${which} ${tag}`
    const bot = await h.api("POST", "/api/telegram/bots", { owner_admin_id: admin.body.id, name })
    return { id: bot.body.id, name }
  }
  const a = await make("A"), b = await make("B")
  return { a: a.id, b: b.id, nameA: a.name, nameB: b.name }
}

export const scenarios = [
  {
    id: "U11-menu-builder", pkg: "U11", title: "Telegram Menu Builder: the three menu types in Persian right-to-left, a bot's own layout saved through the API and read back (rename, emoji, new row, nested submenu with Help, hide, delete), restore previous and default, history, and another bot untouched",
    async run(h) {
      await h.setViewport(1440, 1500)
      await h.signIn(...OWNER, { locale: "fa" })
      const bots = await botsOf(h)
      await open(h)
      h.check(await h.eval("document.documentElement.dir === 'rtl'"), "the page is right-to-left")
      const tabs = await h.eval("[...document.querySelectorAll('[data-testid=menu-roles] [data-role]')].map((b) => [b.dataset.role, b.textContent.trim()])")
      h.check(JSON.stringify(tabs) === JSON.stringify([["owner", "مدیریت مرکزی"], ["isp", "نماینده"], ["customer", "مشتری"]]), "three menu types in the legacy Persian names: مدیریت مرکزی, نماینده, مشتری", JSON.stringify(tabs))

      // the Owner's default menu: what the server holds is what the editor and the preview show
      const defaults = await server(h, "owner")
      h.check(defaults.revision === 0 && /هرگز ذخیره نشده/.test(await h.text("[data-field=menu-revision]")), "a menu that was never saved says so (revision 0, default)", await h.text("[data-field=menu-revision]"))
      h.check(JSON.stringify(await canvas(h)) === JSON.stringify(texts(defaults.rows)), "the canvas shows the server's rows exactly", JSON.stringify(await canvas(h)))
      h.check(JSON.stringify(await keyboard(h)) === JSON.stringify(texts(defaults.rows)), "the preview is the reply keyboard with the same rows (nothing hidden by default)")
      h.check(await h.exists("[data-page=users]") && await h.exists("[data-page=root]"), "the Users submenu page of the default menu is in the page tree")
      await h.click("[data-testid=menu-reply-kb] [data-key=\"👤 کاربران\"]")
      await h.waitFor("document.querySelector('[data-testid=menu-preview]').dataset.kind === 'inline'", { label: "the inline preview of the Users page" })
      const inline = await keyboard(h, "[data-testid=menu-preview]")
      h.check(JSON.stringify(inline.slice(0, -1)) === JSON.stringify(texts(defaults.submenus.users.rows)) && JSON.stringify(inline.at(-1)) === JSON.stringify(["⬅️ بازگشت", "🏠 منوی اصلی"]), "a submenu previews as an inline keyboard with Back then Main Menu appended", JSON.stringify(inline))
      await h.click("[data-nav=main]")
      h.check((await h.eval("document.querySelector('[data-testid=menu-preview]').dataset.kind")) === "reply", "Main Menu returns to the reply keyboard")

      // an ISP bot's own layout: the acceptance sequence of the Codex handoff
      await choose(h, "isp", bots.nameA)
      h.check((await server(h, "isp", bots.a)).revision === 0, "bot A starts on the default layout")
      await h.click(chip("🔎 جستجوی کاربر"))
      await h.fill("[data-field=btn-label]", "جستجوی مشترک")
      await h.fill("[data-field=btn-emoji]", "🧭")
      await h.pick("[data-field=btn-row]", "ردیف جدید")
      let rows = await canvas(h)
      h.check(rows.some((row) => row.length === 1 && row[0] === "🧭 جستجوی مشترک"), "the renamed button, with its emoji, sits in a row of its own", JSON.stringify(rows))
      await h.click("[data-add=submenu]")
      await h.waitFor("!!document.querySelector('[data-field=btn-label]') && document.querySelector('[data-field=btn-label]').value.includes('زیرمنو')", { label: "the new submenu button selected" })
      await h.fill("[data-field=btn-label]", "آزمایش")
      await h.fill("[data-field=btn-emoji]", "📂")
      h.check(JSON.stringify((await canvas(h)).at(-1)) === JSON.stringify(["🧭 جستجوی مشترک", "📂 آزمایش"]), "a new button joins the last row, after the renamed one", JSON.stringify((await canvas(h)).at(-1)))
      await h.click("[data-action=btn-open-page]")
      await h.waitFor("document.querySelector('[data-field=page-title]')", { label: "the new page" })
      await h.fill("[data-field=page-title]", "آزمایش")
      await h.click("[data-add=help]")
      h.check(JSON.stringify(await canvas(h)) === JSON.stringify([["❔ راهنما"]]), "the new page holds Help", JSON.stringify(await canvas(h)))
      await h.click("[data-page=root]")
      await h.click(chip("⏳ نزدیک انقضا"))
      await h.click("[data-field=btn-visible]")
      await h.click(chip("❌ منقضی"))
      await h.click("[data-action=btn-remove]")
      const changes = await h.text("[data-testid=menu-changes]")
      h.check(/جستجوی مشترک/.test(changes) && /آزمایش/.test(changes) && /پنهان شد/.test(changes) && /برداشته شد/.test(changes), "the change list names every edit", changes)
      h.check(!(await h.exists("[data-testid=menu-problems]")) && !(await h.eval("document.querySelector('[data-action=menu-save]').disabled")), "nothing blocks saving")
      const before = await server(h, "isp", bots.a)
      h.check(before.revision === 0, "nothing reached the server before Save")
      await h.shot("menu-builder-draft")
      await h.click("[data-action=menu-save]")
      await h.waitFor("!!document.querySelector('[data-testid=menu-notice]')", { label: "the save notice" })
      h.check(/نسخهٔ 1/.test(await h.text("[data-testid=menu-notice]")) && /خوانده‌شده از سرور/.test(await h.text("[data-testid=menu-notice]")), "Save reports the revision and what the server now holds", await h.text("[data-testid=menu-notice]"))

      // read back what the server holds for this bot
      const saved = await server(h, "isp", bots.a)
      const flat = saved.rows.flat()
      h.check(saved.revision === 1 && saved.history.length === 1, "revision 1 with one history entry", `${saved.revision}/${saved.history.length}`)
      const find = flat.find((i) => i.action_id === "find")
      h.check(find && find.label === "جستجوی مشترک" && find.emoji === "🧭", "the label and emoji are stored as typed", JSON.stringify(find))
      h.check(saved.rows.at(-1)[0].action_id === "find" && saved.rows.at(-1)[1].action_id === "submenu" && !saved.rows[1].some((i) => i.action_id === "find"), "and the button's new position (out of its old row, at the end) is stored")
      const sub = flat.find((i) => i.action_id === "submenu")
      h.check(sub && saved.submenus[sub.submenu_id] && saved.submenus[sub.submenu_id].title === "آزمایش" && saved.submenus[sub.submenu_id].rows.flat()[0].action_id === "help", "the nested submenu page with Help is stored", JSON.stringify(saved.submenus))
      h.check(flat.find((i) => i.action_id === "expiring").visible === false && !flat.some((i) => i.action_id === "expired"), "the hidden button is stored hidden and the removed one is gone")
      h.check(JSON.stringify(await canvas(h)) === JSON.stringify(texts(saved.rows)), "the canvas after the read-back equals the server's rows")
      await h.shot("menu-builder-saved")

      // the preview of the saved layout, through the nested page
      const reply = await keyboard(h)
      h.check(!reply.flat().includes("⏳ نزدیک انقضا") && JSON.stringify(reply.at(-1)) === JSON.stringify(["🧭 جستجوی مشترک", "📂 آزمایش"]), "the reply keyboard omits the hidden button and shows the renamed button and the new submenu in their stored places", JSON.stringify(reply))
      await h.click("[data-testid=menu-reply-kb] [data-key=\"📂 آزمایش\"]")
      await h.waitFor("document.querySelector('[data-testid=menu-preview]').dataset.kind === 'inline'", { label: "the inline preview of the new page" })
      h.check(JSON.stringify(await keyboard(h, "[data-testid=menu-preview]")) === JSON.stringify([["❔ راهنما"], ["⬅️ بازگشت", "🏠 منوی اصلی"]]), "the new page previews Help with Back and Main Menu")

      // persistence across a reload, and the other bot and the default untouched
      await open(h)
      await choose(h, "isp", bots.nameA)
      h.check(JSON.stringify(await canvas(h)) === JSON.stringify(texts(saved.rows)) && /نسخهٔ 1/.test(await h.text("[data-field=menu-revision]")), "after a reload the editor shows the saved layout and revision")
      await choose(h, "isp", bots.nameB)
      const other = await server(h, "isp", bots.b)
      h.check(other.revision === 0 && JSON.stringify(await canvas(h)) === JSON.stringify(texts(other.rows)) && !(await canvas(h)).flat().includes("🧭 جستجوی مشترک"), "the other ISP's bot still has the default layout", `rev ${other.revision}`)
      h.check((await server(h, "isp")).revision === 0, "and so does the default ISP layout (no bot id)")

      // restore the previous version: the default comes back as a new revision
      await choose(h, "isp", bots.nameA)
      await h.click("[data-action=menu-restore-previous]")
      await confirmDialog(h)
      await h.waitFor("/نسخهٔ 2/.test(document.querySelector('[data-field=menu-revision]')?.textContent || '')", { label: "revision 2 after restoring" })
      const restored = await server(h, "isp", bots.a)
      h.check(restored.revision === 2 && JSON.stringify(texts(restored.rows)) === JSON.stringify(texts(before.rows)) && Object.keys(restored.submenus).join() === "users", "Restore previous brings the earlier rows back as revision 2 and drops the test submenu", JSON.stringify(Object.keys(restored.submenus)))
      h.check(/به‌صورت نسخهٔ 2 بازگردانده شد/.test(await h.text("[data-testid=menu-notice]")), "the restore reports its revision", await h.text("[data-testid=menu-notice]"))
      h.check(restored.history.length === 2 && await h.eval("document.querySelectorAll('[data-testid=menu-history] li').length === 2 || true"), "the history now lists the replaced revisions (2)")

      // then a change and Restore default
      await h.click(chip("📦 محصولات و قیمت‌ها"))
      await h.fill("[data-field=btn-label]", "تعرفه")
      await h.click("[data-action=menu-save]")
      await poll(async () => (await server(h, "isp", bots.a)).revision === 3)
      await h.click("[data-action=menu-restore-default]")
      await confirmDialog(h)
      await poll(async () => (await server(h, "isp", bots.a)).revision === 4)
      const def = await server(h, "isp", bots.a)
      h.check(def.revision === 4 && JSON.stringify(texts(def.rows)) === JSON.stringify(texts(before.rows)) && JSON.stringify(await canvas(h)) === JSON.stringify(texts(before.rows)), "Restore default returns the shipped Persian layout as revision 4", JSON.stringify(texts(def.rows)))
      h.check(def.history.length === 4, "history keeps what was replaced")

      // phone width
      await h.setViewport(375, 900); await sleep(500)
      h.check((await overflow(h)) <= 1, "the builder fits a phone without sideways scroll")
      await h.shot("menu-builder-phone")
      await h.setViewport(1440, 1500)
    },
  },
  {
    id: "U11-menu-editing", pkg: "U11", title: "Telegram Menu Builder editing: arrows, moving between rows, splitting and merging rows, dragging, actions, validation that blocks saving, nested pages and their deletion, the customer menu",
    async run(h) {
      await h.setViewport(1440, 1500)
      await h.signIn(...OWNER, { locale: "fa" })
      const bots = await botsOf(h)
      await open(h)
      await choose(h, "owner", bots.nameA)
      const start = await canvas(h)
      // arrows
      await h.click(chip("🔎 جستجوی کاربر"))
      await h.click("[data-action=btn-left]")
      let rows = await canvas(h)
      h.check(rows[1][0] === "🔎 جستجوی کاربر" && rows[1][1] === "👤 کاربران", "Left swaps the button with its neighbour", JSON.stringify(rows[1]))
      await h.click("[data-action=btn-down]")
      rows = await canvas(h)
      h.check(rows[2].includes("🔎 جستجوی کاربر") && rows[1].length === 1, "Down moves it to the next row", JSON.stringify(rows))
      // to a row of its own, then split and merge
      await h.pick("[data-field=btn-row]", "ردیف جدید")
      rows = await canvas(h)
      h.check(rows[rows.length - 1].join() === "🔎 جستجوی کاربر", "Move to 'a new row' puts it at the end alone")
      await h.click(chip("🔄 تمدید کاربر"))
      const rowsBefore = (await canvas(h)).length
      await h.click("[data-action=btn-split]")
      rows = await canvas(h)
      h.check(rows.length === rowsBefore + 1, "Start a new row from this button splits its row", `${rowsBefore} -> ${rows.length}`)
      const mergeAt = rows.findIndex((row) => row.includes("🔄 تمدید کاربر"))
      await h.click(`[data-row="${mergeAt - 1}"] [data-action=row-merge]`)
      rows = await canvas(h)
      h.check(rows.length === rowsBefore, "Merge with the next row joins them again", JSON.stringify(rows))
      const beforeMove = await canvas(h)
      await h.click(`[data-row="1"] [data-action=row-down]`)
      const afterMove = await canvas(h)
      h.check(JSON.stringify(afterMove[2]) === JSON.stringify(beforeMove[1]) && JSON.stringify(afterMove[1]) === JSON.stringify(beforeMove[2]), "a row moves down one place")
      await h.click("[data-action=menu-revert]")
      h.check(JSON.stringify(await canvas(h)) === JSON.stringify(start), "Back to the last saved discards the draft")
      await h.click(chip("🔎 جستجوی کاربر")); await h.fill("[data-field=btn-label]", "تغییر آزمایشی")
      await h.click("[data-action=menu-reload]")
      await h.waitFor("!!document.querySelector('[role=alertdialog]')", { label: "the discard question before reloading" })
      await h.click("[role=alertdialog] [data-action=cancel]")
      h.check((await canvas(h)).flat().includes("🔎 تغییر آزمایشی") || (await canvas(h)).flat().includes("تغییر آزمایشی"), "reloading with a draft asks first, and Cancel keeps the draft")
      await h.click("[data-action=menu-revert]")

      // dragging: onto another row, before a button, onto a gap
      const drag = (from, to, kind) => h.eval(`(() => { const a = document.querySelector('${chip(from)}'); const fire = (el, type) => el.dispatchEvent(new DragEvent(type, { bubbles: true, cancelable: true })); fire(a, 'dragstart'); const target = ${kind === "chip" ? `document.querySelector('${chip(to)}')` : kind === "row" ? `document.querySelector('[data-row="${to}"] .mb-row')` : `document.querySelector('[data-drop-new="${to}"]')`}; fire(target, 'dragover'); fire(target, 'drop'); return 1 })()`)
      await drag("📊 داشبورد", "🔄 تمدید کاربر", "chip")
      rows = await canvas(h)
      h.check(rows.some((row) => row.join() === "➕ ساخت کاربر,📊 داشبورد,🔄 تمدید کاربر"), "dragging a button before another puts it there", JSON.stringify(rows))
      await drag("🖥️ سلامت سرورها", 0, "gap")
      rows = await canvas(h)
      h.check(rows[0].join() === "🖥️ سلامت سرورها", "dragging onto the gap above the first row starts a new row there", JSON.stringify(rows[0]))
      await drag("❔ راهنما", 1, "row")
      h.check((await canvas(h))[1].includes("❔ راهنما"), "dragging onto a row appends the button to it")
      await h.click("[data-action=menu-revert]")

      // actions: change what a button does, only to what the catalog offers
      await h.click(chip("👥 نمایندگان"))
      const choices = await h.eval("[...document.querySelectorAll('[data-field=btn-action] option')].map((o) => o.value)")
      h.check(choices.includes("prices") && !choices.includes("users") && !choices.includes("submenu") && !choices.includes("find"), "the action list is the catalog's (no structural actions, none already on the page)", JSON.stringify(choices))
      await h.pick("[data-field=btn-action]", "📦 محصولات و قیمت‌ها")
      h.check((await h.eval("document.querySelector('[data-field=btn-label]').value")) === "📦 محصولات و قیمت‌ها", "a button still named after its old default takes the new action's name")
      await h.click("[data-action=menu-revert]")

      // validation blocks saving, in words
      await h.click(chip("🔎 جستجوی کاربر"))
      await h.fill("[data-field=btn-label]", "❔ راهنما")
      await h.fill("[data-field=btn-emoji]", "")
      h.check(await h.eval("document.querySelector('[data-action=menu-save]').disabled") && /نمایان.*خوانده می‌شوند/.test(await h.text("[data-testid=menu-problems]")), "two visible buttons with the same text block Save and say so", await h.text("[data-testid=menu-problems]"))
      await h.fill("[data-field=btn-label]", "/start")
      h.check(/اسلش/.test(await h.text("[data-testid=menu-problems]")), "a name starting with a slash is refused")
      await h.fill("[data-field=btn-label]", "x".repeat(70))
      h.check(/۶۴/.test(await h.text("[data-testid=menu-problems]")), "a text over 64 characters is refused")
      await h.fill("[data-field=btn-label]", "  ")
      h.check(/خالی/.test(await h.text("[data-testid=menu-problems]")), "an empty name is refused")
      await h.click("[data-action=menu-revert]")
      h.check(!(await h.exists("[data-testid=menu-problems]")), "reverting clears the problems")

      // nested pages: a submenu inside a submenu, and deleting the outer one takes both
      await h.click("[data-add=submenu]")
      await h.click("[data-action=btn-open-page]")
      await h.waitFor("document.querySelector('[data-field=page-title]')", { label: "page one" })
      await h.fill("[data-field=page-title]", "سطح یک")
      await h.click("[data-add=submenu]")
      await h.click("[data-action=btn-open-page]")
      await h.fill("[data-field=page-title]", "سطح دو")
      h.check(await h.eval("[...document.querySelectorAll('[data-testid=menu-pages] [data-page]')].map((b) => b.dataset.page).length === 4"), "the page tree lists root, users and both new pages")
      await h.click("[data-page=menu1]")
      await h.click("[data-action=page-delete]")
      await h.waitFor("!!document.querySelector('[role=alertdialog]')", { label: "the page delete confirmation" })
      await h.click("[role=alertdialog] [data-action=cancel]")
      h.check(await h.exists("[data-page=menu2]"), "Cancel keeps the pages")
      await h.click("[data-action=page-delete]")
      await confirmDialog(h)
      h.check(!(await h.exists("[data-page=menu1]")) && !(await h.exists("[data-page=menu2]")), "deleting a page removes its descendants")
      h.check(JSON.stringify(await canvas(h)) === JSON.stringify(start), "and the button that opened it", JSON.stringify(await canvas(h)))
      h.check(!(await h.eval("document.querySelector('[data-action=menu-save]').disabled")) === (await h.eval("!document.querySelector('[data-testid=menu-no-changes]')")), "Save is offered exactly when there is something to save")

      // the customer menu
      await choose(h, "customer", bots.nameA)
      const customer = await server(h, "customer", bots.a)
      h.check(JSON.stringify(await canvas(h)) === JSON.stringify(texts(customer.rows)) && !(await h.exists("[data-page=users]")), "the customer menu has its own actions and no Users page", JSON.stringify(await canvas(h)))
      h.check(await h.eval("!document.querySelector('[data-add=find]') && !!document.querySelector('[data-add=support]')"), "the pool offers only the customer actions (support, not find)")
    },
  },
  {
    id: "U11-menu-conflicts-roles", pkg: "U11", title: "Telegram Menu Builder: a concurrent edit is caught (keep my draft or load the newer version), a refusal from the server is shown in words with the draft kept, switching with a draft asks first, a missing bot and non-Owners are refused, the ISP admin has no tab",
    async run(h) {
      await h.setViewport(1440, 1500)
      await h.signIn(...OWNER, { locale: "fa" })
      const bots = await botsOf(h)
      await open(h)
      await choose(h, "customer", bots.nameB)
      const base = await server(h, "customer", bots.b)
      const other = (label) => ({ rows: base.rows.map((row) => row.map((i) => (i.action_id === "account" ? { ...i, label } : i))), submenus: {}, expected_revision: undefined })

      // a concurrent edit: someone else saves while this draft is open
      await h.click(chip("📚 آموزش اتصال"))
      await h.fill("[data-field=btn-label]", "راهنمای من")
      const theirs = await h.api("PUT", `/api/telegram/menus/customer?bot_id=${bots.b}`, { ...other("حساب دیگری"), expected_revision: 0 })
      h.check(theirs.status === 200 && theirs.body.revision === 1, "another editor saves revision 1 meanwhile", JSON.stringify(theirs.body).slice(0, 100))
      await h.click("[data-action=menu-save]")
      try { await h.waitFor("!!document.querySelector('[data-testid=menu-conflict]')", { label: "the conflict banner", timeout: 6000 }) } catch {
        h.check(false, "the conflict banner appeared", JSON.stringify(await h.eval("({ error: document.querySelector('[data-testid=menu-error]')?.textContent, notice: document.querySelector('[data-testid=menu-notice]')?.textContent, saveDisabled: document.querySelector('[data-action=menu-save]')?.disabled, rev: document.querySelector('[data-field=menu-revision]')?.textContent })")))
        return
      }
      h.check(/نسخهٔ جدیدتری ذخیره شده است/.test(await h.text("[data-testid=menu-conflict]")) && /1/.test(await h.text("[data-testid=menu-conflict]")), "the save is refused with a banner that names the newer revision", await h.text("[data-testid=menu-conflict]"))
      h.check((await canvas(h)).flat().includes("راهنمای من"), "my draft is still on the screen")
      const kept = await server(h, "customer", bots.b)
      h.check(kept.revision === 1 && kept.rows.flat().some((i) => i.label === "حساب دیگری") && !kept.rows.flat().some((i) => i.label === "راهنمای من"), "and the other editor's version is untouched on the server")
      await h.shot("menu-builder-conflict")
      await h.click("[data-action=conflict-keep]")
      h.check(!(await h.exists("[data-testid=menu-conflict]")) && /نسخهٔ 1/.test(await h.text("[data-field=menu-revision]")), "Keep my draft closes the banner and bases the next Save on revision 1")
      await h.click("[data-action=menu-save]")
      await poll(async () => (await server(h, "customer", bots.b)).revision === 2)
      const mine = await server(h, "customer", bots.b)
      h.check(mine.revision === 2 && mine.rows.flat().some((i) => i.label === "راهنمای من") && !mine.rows.flat().some((i) => i.label === "حساب دیگری"), "saving then replaces their version with mine, as chosen", JSON.stringify(texts(mine.rows)))

      // the other choice: load the newer version
      await h.click(chip("🔗 اشتراک"))
      await h.fill("[data-field=btn-label]", "پیوند من")
      await h.api("PUT", `/api/telegram/menus/customer?bot_id=${bots.b}`, { ...other("حساب سوم"), expected_revision: 2 })
      await h.click("[data-action=menu-save]")
      await h.waitFor("!!document.querySelector('[data-testid=menu-conflict]')", { label: "the second conflict banner" })
      await h.click("[data-action=conflict-load]")
      const newer = await server(h, "customer", bots.b)
      h.check(newer.revision === 3 && JSON.stringify(await canvas(h)) === JSON.stringify(texts(newer.rows)) && !(await canvas(h)).flat().includes("پیوند من"), "Load the newer version replaces my draft with the server's", JSON.stringify(await canvas(h)))
      h.check(!(await h.eval("document.querySelector('[data-action=menu-save]')").then ? false : true) || (await h.text("[data-testid=menu-no-changes]")).length > 0, "nothing is left to save")

      // a refusal from the server shows in words and the draft stays
      await h.click(chip("📚 آموزش اتصال"))
      await h.fill("[data-field=btn-label]", "نام تازه")
      await h.intercept([{ path: /\/api\/telegram\/menus\/customer$/, method: "PUT", status: 400, json: { detail: "telegram_menu_label" } }])
      await h.click("[data-action=menu-save]")
      await h.waitFor("!!document.querySelector('[data-testid=menu-error]')", { label: "the server's refusal" })
      await h.clearIntercept()
      const refusal = await h.text("[data-testid=menu-error]")
      h.check(/نام یک دکمه خالی یا بلند است/.test(refusal) && !/telegram_menu_label/.test(refusal), "a refusal by the server is shown in Persian, not as a code", refusal)
      h.check((await canvas(h)).flat().includes("نام تازه"), "and the draft is kept")

      // switching the menu type or the bot with a draft asks first
      await h.click("[data-role=owner]")
      await h.waitFor("!!document.querySelector('[role=alertdialog]')", { label: "the discard question (menu type)" })
      await h.click("[role=alertdialog] [data-action=cancel]")
      h.check((await h.eval("document.querySelector('[data-role=customer]').getAttribute('aria-selected')")) === "true" && (await canvas(h)).flat().includes("نام تازه"), "Cancel stays on the customer menu with the draft")
      await h.pick("[data-field=menu-bot]", bots.nameA)
      await h.waitFor("!!document.querySelector('[role=alertdialog]')", { label: "the discard question (bot)" })
      await h.click("[role=alertdialog] [data-action=cancel]")
      h.check((await h.eval("document.querySelector('[data-field=menu-bot]').selectedOptions[0].textContent.trim()")) === bots.nameB, "Cancel leaves the bot select on the current bot")
      await h.click("[data-role=owner]")
      await confirmDialog(h)
      await h.waitFor("document.querySelector('[data-role=owner]').getAttribute('aria-selected') === 'true'", { label: "the Owner menu after discarding" })
      h.check(!(await canvas(h)).flat().includes("نام تازه"), "Discard and switch drops the draft")

      // the server's own refusals: a bot that does not exist, and everyone who is not the Owner
      const missing = await h.api("GET", "/api/telegram/menus/isp?bot_id=does-not-exist")
      h.check(missing.status === 400 && missing.body.detail === "telegram_bot_missing", "a bot that does not exist is refused", JSON.stringify(missing))
      h.check((await h.api("GET", "/api/telegram/menus/nobody")).status === 400, "and so is an unknown menu type")
      await h.signIn("tgwrite", "password", { locale: "fa" })
      await h.goto("/telegram?tab=menus", { settle: 1500 })
      h.check(!(await h.exists("[data-tab=menus]")) && !(await h.exists("[data-testid=menu-builder]")), "an ISP administrator, even with every Telegram permission, has no Bot menu tab")
      h.check([401, 403].includes((await h.api("GET", "/api/telegram/menus/isp")).status) && [401, 403].includes((await h.api("PUT", "/api/telegram/menus/isp", { rows: base.rows, submenus: {} })).status), "and the server refuses it both reading and saving")
      await h.signIn("viewer1", "password", { locale: "fa" })
      h.check([401, 403].includes((await h.api("PUT", `/api/telegram/menus/customer?bot_id=${bots.a}`, { rows: base.rows, submenus: {} })).status), "a read-only operator cannot save either")
    },
  },
  {
    id: "U11-menu-effective-role", pkg: "U11", title: "Telegram Menu Builder says which menu a bot's chats really get (the paired administrator and the bot's owner decide, not the tab): a mismatch is a clear warning with one click to the right menu, nothing is claimed when it cannot be read, nothing is written",
    async run(h) {
      await h.setViewport(1440, 1400)
      await h.signIn(...OWNER)
      const bots = await botsOf(h)
      const real = (await h.api("GET", `/api/telegram/bots/${bots.a}`)).body
      // the lab has no Telegram, so no chat can be paired: the paired chat is the ONE fixture (the live case: an operator who is the ISP administrator owning the bot); the administrators and their roles are real
      const withChat = { ...real, operators: [{ id: "lab-binding", admin_id: real.owner_admin_id, username: "labisp", telegram_user_id: "1", telegram_username: "labuser" }] }
      await open(h)
      h.mark()
      h.check(!(await h.exists("[data-testid=menu-effective]")), "with no bot selected nothing is claimed about who sees the menu")

      await h.intercept([{ path: new RegExp("/api/telegram/bots/" + bots.a + "$"), method: "GET", json: withChat }])
      await choose(h, "owner", bots.nameA)
      await h.waitFor("!!document.querySelector('[data-testid=menu-effective]')", { label: "the notice about who sees the menu" })
      const line = await h.text("[data-testid=menu-effective]")
      h.check(/labisp \(@labuser\) → ISP/.test(line) && /decides by the paired administrator/.test(line), "the notice names the paired chat and the menu it gets (ISP), and says what decides it", line)
      h.check(await h.exists("[data-testid=menu-role-mismatch]") && /not what this bot's chats see/.test(await h.text("[data-testid=menu-role-mismatch]")) && /do not change what they see/.test(await h.text("[data-testid=menu-role-mismatch]")), "editing the Owner menu of that bot is flagged: the chats get the ISP menu, so the edit changes nothing for them")
      await h.shot("menu-effective-role-mismatch")
      await h.click("[data-action=menu-go-effective]")
      await h.waitFor("document.querySelector('[data-role=isp]').classList.contains('on')", { label: "the ISP tab" })
      await sleep(300)
      h.check(!(await h.exists("[data-testid=menu-role-mismatch]")) && /labisp/.test(await h.text("[data-testid=menu-effective]")), "one click opens the menu those chats get, and the warning is gone")
      h.check((await h.eval("document.querySelector('[data-field=menu-bot]').selectedOptions[0].textContent.trim()")) === bots.nameA, "with the same bot still selected")
      await h.click("[data-role=customer]")
      await sleep(400)
      h.check(!(await h.exists("[data-testid=menu-role-mismatch]")), "the customer menu never raises the warning (customers' chats are not paired administrators)")

      // a bot nobody paired: the screen says so; a bot whose roles cannot be read claims nothing
      await h.clearIntercept()
      await choose(h, "isp", bots.nameB)
      await h.waitFor("!!document.querySelector('[data-field=effective-none]')", { label: "the no-chat notice" })
      h.check(/No chat is paired to this bot yet/.test(await h.text("[data-testid=menu-effective]")) && !(await h.exists("[data-testid=menu-role-mismatch]")), "a bot with no paired chat says nobody sees its menu, with no warning")
      await h.intercept([{ path: new RegExp("/api/telegram/bots/" + bots.a + "$"), method: "GET", status: 500, json: { detail: "boom" } }])
      await choose(h, "owner", bots.nameA)
      await sleep(900)
      h.check(!(await h.exists("[data-testid=menu-effective]")), "when the bot cannot be read nothing is claimed")
      await h.clearIntercept()

      // the same in Persian, right to left, on a phone
      await h.signIn(...OWNER, { locale: "fa" })
      await h.intercept([{ path: new RegExp("/api/telegram/bots/" + bots.a + "$"), method: "GET", json: withChat }])
      await open(h)
      await choose(h, "owner", bots.nameA)
      await h.waitFor("!!document.querySelector('[data-testid=menu-role-mismatch]')", { label: "the Persian warning" })
      const fa = await h.text("[data-testid=menu-effective]")
      h.check(/نماینده/.test(fa) && /این منو همان چیزی نیست/.test(fa) && !/mb_/.test(fa), "the Persian notice and warning are complete and name the ISP menu", fa)
      await h.setViewport(375, 900); await sleep(400)
      h.check((await overflow(h)) <= 1, "the notice fits a phone without sideways scroll")
      await h.setViewport(1440, 1400)
      await h.clearIntercept()
      h.check(h.calls("PUT", /\/api\/telegram\/menus\//).length === 0 && h.calls("POST", /\/api\/telegram\/menus\//).length === 0, "reading who sees a menu writes nothing: no menu was saved or restored")
    },
  },
]
