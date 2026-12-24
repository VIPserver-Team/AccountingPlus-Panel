// My account: the Owner changes the username and password it signs in with. The same disposable lab as the others: the lab's own Owner (never a real account) changes its
// login, signs in again with the new details, is refused with the old ones, and the scenario puts the original login back at the end (also when a check fails).
const OWNER = ["owner", "owner-password"]
const NEW_NAME = "boss-lab"
const NEW_PASS = "7"                          // one character: no minimum length
const FORM = "[data-form=my-account]"
const field = (name) => `${FORM} input[name=${name}]`

export const scenarios = [
  {
    id: "U17-owner-account", pkg: "U17", title: "My account: the Owner changes its username and password (current password required), signs in with the new details and not the old ones",
    async run(h) {
      await h.setViewport(1440, 900)
      let login = [...OWNER]
      const submit = async () => { await h.click(`${FORM} button[type=submit]`) }
      const disabled = () => h.eval(`document.querySelector(${JSON.stringify(FORM + " button[type=submit]")}).disabled`)
      const settle = (expression, label) => h.waitFor(expression, { label, timeout: 12000 })
      try {
        h.check(await h.signIn(...login), "the lab Owner signs in")

        // where the controls are: Settings points to it, the header account menu and the System group of the sidebar list it
        await h.goto("/settings?tab=account", { settle: 1200 })
        h.check(await h.exists("[data-section=my-account-link] [data-action=open-my-account]") && !(await h.exists("[data-form=admin-password]")), "Settings points the Owner to My account (the old password-only form is gone for the Owner)")
        h.check(await h.exists(".nav-link[href='/account']"), "the sidebar lists My account under System")
        await h.click(".account-btn")
        h.check(await h.exists("[data-action=my-account]"), "the account menu offers My account")
        await h.click("[data-action=my-account]")
        await settle(`!!document.querySelector(${JSON.stringify(FORM)})`, "the My account form")
        h.check((await h.eval("location.pathname")) === "/account", "the page is /account")
        h.check((await h.count("h1:not(.sr-only)")) === 1 && (await h.text(".crumb-page")).length > 0, "one visible title, in the header")
        h.check((await h.eval(`document.querySelector(${JSON.stringify(field("username"))}).value`)) === "owner", "the username field starts with the current username")
        h.check(await disabled(), "Save is off while nothing is changed")
        await h.shot("account-desktop")

        // a wrong current password changes nothing and does NOT sign the Owner out
        await h.fill(field("username"), NEW_NAME)
        await h.fill(field("current-password"), "not-the-password")
        await submit()
        await settle(`!!document.querySelector(${JSON.stringify(FORM + " .error")})`, "the wrong-password message")
        h.check((await h.text(FORM + " .error")).length > 10 && (await h.eval("location.pathname")) === "/account" && !!(await h.eval("localStorage.getItem('ng-token')")), "a wrong current password is explained and the Owner stays signed in")
        h.check((await h.api("GET", "/api/me")).body.username === "owner", "nothing was changed on the server")
        h.check((await h.eval(`document.querySelector(${JSON.stringify(field("current-password"))}).value`)) === "", "the typed password is cleared after a failure")

        // two different new passwords are caught before anything is sent; the button stays off
        await h.fill(field("new-password"), "abc")
        await h.fill(field("repeat-password"), "abd")
        h.check(await h.exists(FORM + " .hint.bad") && await disabled(), "different repeats are flagged and Save stays off")

        // a name another administrator already uses is refused (nothing changes)
        const other = (await h.api("GET", "/api/admins")).body.items.find((row) => !row.owner && row.username !== "owner").username
        await h.fill(field("username"), other)
        await h.fill(field("repeat-password"), "abc")
        await h.fill(field("current-password"), login[1])
        await submit()
        await settle(`!!document.querySelector(${JSON.stringify(FORM + " .error")})`, "the duplicate-name message")
        h.check((await h.text(FORM + " .error")).length > 10 && (await h.api("GET", "/api/me")).body.username === "owner", "an existing administrator name is refused and nothing changed")

        // the real change: a new name and a one-character password in one step
        await h.fill(field("username"), "  " + NEW_NAME + "  ")
        await h.fill(field("new-password"), NEW_PASS)
        await h.fill(field("repeat-password"), NEW_PASS)
        await h.fill(field("current-password"), login[1])
        await submit()
        await settle("location.pathname === '/login'", "the sign-in page after the change")
        h.check(!(await h.eval("localStorage.getItem('ng-token')")), "the saved token is gone")
        h.check((await h.eval("document.querySelector('#login-user').value")) === NEW_NAME, "the sign-in starts with the new username (spaces trimmed)")
        h.check((await h.text(".login .ok")).includes(NEW_NAME), "and says what changed")
        h.check((await h.eval("document.activeElement && document.activeElement.id")) === "login-pass", "the cursor is in the password field")
        h.check(!(await h.eval("document.querySelector('#login-pass').value")), "no password is ever prefilled")
        login = [NEW_NAME, NEW_PASS]
        await h.shot("account-signin-after")

        h.check(!(await h.signIn(...OWNER)), "the old username and password are rejected")
        h.check(!(await h.signIn(NEW_NAME, OWNER[1])), "the new username with the old password is rejected")
        h.check(!(await h.signIn(OWNER[0], NEW_PASS)), "the old username with the new password is rejected")
        h.check(await h.signIn(...login), "the new details sign in")
        const me = (await h.api("GET", "/api/me")).body
        h.check(me.role === "owner" && me.username === NEW_NAME && (await h.api("GET", "/api/resellers")).status === 200, "it is still the Owner with full access", JSON.stringify(me))
        await h.goto("/", { settle: 1500 })
        h.check((await h.text(".who-name")).includes(NEW_NAME), "the header shows the new username")

        // the Persian layout of the same page, and a phone with no sideways scroll
        await h.signIn(...login, { locale: "fa" })
        await h.goto("/account", { settle: 1200 })
        h.check((await h.eval("document.documentElement.dir")) === "rtl" && /[؀-ۿ]/.test(await h.text(FORM + " h2")) && /[؀-ۿ]/.test(await h.text(FORM + " .notice")), "Persian: right to left, with Persian texts")
        await h.shot("account-fa")
        await h.setViewport(390, 844, 2)
        await h.goto("/account", { settle: 1200 })
        h.check(await h.eval("document.documentElement.scrollWidth <= innerWidth + 1"), "phone: the page does not scroll sideways")
        await h.shot("account-phone")
        await h.setViewport(1440, 900)

        // put the original login back through the page itself (username only, then password only)
        await h.signIn(...login, { locale: "en" })
        await h.goto("/account", { settle: 1200 })
        await h.fill(field("username"), OWNER[0])
        await h.fill(field("current-password"), login[1])
        await submit()
        await settle("location.pathname === '/login'", "the sign-in after the rename back")
        login = [OWNER[0], NEW_PASS]
        h.check(await h.signIn(...login), "username-only change: the new name works with the same password")
        await h.goto("/account", { settle: 1200 })
        await h.fill(field("new-password"), OWNER[1])
        await h.fill(field("repeat-password"), OWNER[1])
        await h.fill(field("current-password"), NEW_PASS)
        await submit()
        await settle("location.pathname === '/login'", "the sign-in after the password back")
        login = [...OWNER]
        h.check(await h.signIn(...login), "password-only change: the original login is back")
      } finally {
        if (login[0] !== OWNER[0] || login[1] !== OWNER[1]) {            // a failed check must not leave the lab with a changed Owner for the scenarios after this one
          if (await h.signIn(...login)) await h.api("POST", "/api/me/credentials", { current_password: login[1], new_username: OWNER[0], new_password: OWNER[1] })
        }
      }
    },
  },
]
