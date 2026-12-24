const owner = ["owner", "owner-password"]
const ready = (h, selector) => h.waitFor(`!!document.querySelector(${JSON.stringify(selector)})`, { label: selector })

export const scenarios = [
  {
    id: "U20-private-link", pkg: "U20", title: "Customer Details opens the original private link and displays its QR code",
    async run(h) {
      h.check(await h.signIn(...owner), "the lab Owner signs in")
      const items = (await h.api("GET", "/api/customers?page_size=1&status=active")).body.items
      const customer = items[0]
      const origin = `/users/${customer.id}`
      await h.goto(origin)
      await ready(h, '[data-action="personal-link"]')
      await h.click('[data-action="personal-link"]')
      await ready(h, '[data-action="generate"]')
      await h.click('[data-action="generate"]')
      await ready(h, '[data-field="link"]')
      const href = await h.eval("document.querySelector('[data-action=open-page]').getAttribute('href')")
      h.check(new URL(href).pathname === "/c" && new URL(href).hash.length > 20, "Open Link retains the original fragment-only URL")
      await h.eval("Object.defineProperty(navigator, 'clipboard', { value: { writeText: async value => { window.copiedPrivateLink = value } } })")
      await h.click('[data-action="copy-link"]')
      h.check(await h.eval("window.copiedPrivateLink === document.querySelector('[data-field=link]').value"), "Copy Link copies the exact URL")
      await h.click('[data-action="qr-link"]')
      h.check(await h.exists('[data-field="link-qr"] svg'), "the link QR is rendered in the browser")
      const path = (await h.api("GET", `/api/customers/${customer.id}/portal-link`)).body
      h.check(path.expires_at === null, "new link is permanent")
      await h.goto(origin)
      await ready(h, '[data-action="personal-link"]')
      await h.click('[data-action="personal-link"]')
      await ready(h, '[data-field="link"]')
      h.check(await h.eval(`document.querySelector('[data-field=link]').value === ${JSON.stringify(href)}`), "reopening returns the same link")
      const url = new URL(href)
      await h.goto(url.pathname + url.hash)
      await h.waitFor(`document.body.innerText.includes(${JSON.stringify(customer.username)})`, { label: "customer's public portal" })
      h.check(await h.eval("![...Object.values(localStorage), ...Object.values(sessionStorage)].some(value => value.includes(location.hash.slice(1)))"), "the public portal never stores the fragment token")
    },
  },
  {
    id: "U20-wireguard-groups", pkg: "U20", title: "WireGuard groups: an unused group is renamed and deleted; the only group that active WireGuard customers fall back to cannot be deleted",
    async run(h) {
      h.check(await h.signIn(...owner), "the lab Owner signs in")
      // The backend refuses to delete the ONLY WireGuard group while active customers with WireGuard have no group mapping (it is their
      // default). Earlier scenarios of the shared lab leave such customers, so a lone new group would be undeletable there and deletable
      // alone: a keeper group makes the deletion under test independent of order, and the refusal is checked on its own below.
      const keeper = await h.api("POST", "/api/wireguard/groups", { name: "U20 keeper", subnet: null, listen_port: 51821, server_ids: [], endpoint_domain: "", dns: [], allowed_ips: ["0.0.0.0/0"] })
      h.check(keeper.status === 200, "a second group exists", JSON.stringify(keeper.body).slice(0, 160))
      await h.goto("/wireguard")
      await ready(h, '[data-action="wg-new-group"]')
      await h.click('[data-action="wg-new-group"]')
      await h.fill('[data-field="wg-group-name"]', "Browser lab")
      await h.click('[data-action="wg-group-create"]')
      await ready(h, '[data-group="Browser lab"]')
      await h.click('[data-group="Browser lab"] [data-action="wg-group-edit"]')
      await h.fill('[data-dialog="wg-group-edit"] [data-field="wg-group-name"]', "Renamed lab")
      await h.click('[data-action="wg-save-group"]')
      await ready(h, '[data-group="Renamed lab"]')
      await h.click('[data-group="Renamed lab"] [data-action="wg-group-delete"]')
      await ready(h, '[data-field="wg-group-dependencies"]')
      await h.click('[role="alertdialog"] [data-action="cancel"]')
      h.check(await h.exists('[data-group="Renamed lab"]'), "cancel leaves the existing group intact")
      await h.click('[data-group="Renamed lab"] [data-action="wg-group-delete"]')
      await ready(h, '[data-field="wg-group-dependencies"]')
      h.mark()
      await h.click('[role="alertdialog"] [data-action="confirm"]')
      try {
        await h.waitFor("!document.querySelector('[data-group=\"Renamed lab\"]')", { label: "group removed from list" })
      } catch (exc) {             // say WHY the group did not go: the backend's answer, the page's message, what the backend still holds
        const left = (await h.api("GET", "/api/wireguard/groups")).body.items.filter((g) => g.name === "Renamed lab").length
        const shown = await h.eval("[...document.querySelectorAll('[role=alert], .error, .hint')].map((e) => e.innerText.trim()).filter(Boolean).join(' | ')")
        throw new Error(`${exc.message}; http errors ${JSON.stringify(h.httpErrors)}; page says "${shown}"; backend still holds ${left}`)
      }
      h.check(!(await h.api("GET", "/api/wireguard/groups")).body.items.some(g => g.name === "Renamed lab"), "the group was deleted in the backend")
      // the keeper is now the only group: whether active WireGuard customers depend on it decides, and the screen must say which
      const sole = (await h.api("GET", "/api/wireguard/groups")).body.items.length === 1
      const plan = (await h.api("GET", `/api/wireguard/groups/${keeper.body.id}/delete-plan`)).body
      await h.click('[data-group="U20 keeper"] [data-action="wg-group-delete"]')
      await ready(h, '[data-field="wg-group-dependencies"]')
      const disabled = await h.eval("document.querySelector('[role=alertdialog] [data-action=confirm]').disabled")
      if (sole && plan.default_in_use) {
        h.check(disabled && (await h.count('[role="alertdialog"] .hint')) >= 2, "the only group active WireGuard customers fall back to cannot be deleted, and the dialog says why")
        await h.click('[role="alertdialog"] [data-action="cancel"]')
        h.check((await h.api("POST", `/api/wireguard/groups/${keeper.body.id}/delete`, { confirm: true })).body.detail === "wireguard_group_in_use", "the backend refuses it too")
      } else {
        h.check(!disabled && plan.can_delete, "with no customer depending on it, the last group can be deleted")
        await h.click('[role="alertdialog"] [data-action="confirm"]')
        await h.waitFor("!document.querySelector('[data-group=\"U20 keeper\"]')", { label: "keeper removed" })
      }
      await h.goto("/settings?tab=account")
      const themes = await h.eval("new Set(Array.from(document.querySelectorAll('[data-theme-preview]'), node => node.dataset.themePreview)).size")
      h.check(themes === 5, "all five Galaxy theme previews still render")
    },
  },
]
