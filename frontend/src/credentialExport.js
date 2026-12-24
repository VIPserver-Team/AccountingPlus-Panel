// Credential-bearing PDF / Excel downloads. The server builds the file on demand and answers over an authenticated no-store response; nothing is kept here or there. A fresh password
// confirmation is required first (`/api/me/confirm-password`, valid ten minutes): when it is missing the server says so and the caller shows FreshPasswordDialog, then asks again.
import { reactive } from "vue"
import { api } from "./api"
import { errorText } from "./i18n"

export const FRESH = "fresh_authorization_required"

export const confirmPassword = (password) => api("/api/me/confirm-password", { method: "POST", body: JSON.stringify({ password }) })

/** POST `body` to `path` and save the answer as `fallbackName` (the server's own Content-Disposition name wins). Throws Error(code) like api(). */
export async function downloadFile(path, body, fallbackName) {
  const response = await fetch(path, {
    method: "POST", headers: { "content-type": "application/json", authorization: "Bearer " + localStorage.getItem("ng-token") }, body: JSON.stringify(body),
  })
  if (!response.ok) {
    const failure = await response.json().catch(() => ({}))
    const error = new Error((failure && typeof failure.detail === "string" && failure.detail) || "request_failed")
    error.status = response.status
    throw error
  }
  const named = /filename="([^"]+)"/.exec(response.headers.get("content-disposition") || "")
  const link = document.createElement("a")
  const href = URL.createObjectURL(await response.blob())
  link.href = href
  link.download = (named && named[1]) || fallbackName
  document.body.appendChild(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(href), 4000)
}

export const credentialBody = (format, locale, extra = {}) => ({ format, locale, base_url: location.origin, ...extra })

/** The page-side state of a credential download: run an action; when the server wants a fresh password the dialog shows and the same action runs again once it is confirmed. */
export function useFreshDownload() {
  const state = reactive({ pending: null, busy: false, error: "", done: "" })
  async function run(action) {
    state.error = ""
    state.done = ""
    state.busy = true
    try { await action(); state.done = "dx_done" } catch (exc) {
      if (exc.message === FRESH) state.pending = action
      else state.error = errorText(exc.message)
    } finally { state.busy = false }
  }
  async function confirmed() {
    const action = state.pending
    state.pending = null
    if (action) await run(action)
  }
  return { state, run, confirmed, cancel: () => { state.pending = null } }
}
