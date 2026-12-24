import { reactive } from "vue"

// Toasts for the result of an action (saved, failed, partly done). Errors stay until dismissed, the rest fade after a few seconds.
export const toasts = reactive([])
let next = 1

export function notify(text, kind = "ok") {
  const id = next++
  toasts.push({ id, text, kind })
  if (kind !== "error") setTimeout(() => dismiss(id), 5000)
  return id
}
export function dismiss(id) {
  const at = toasts.findIndex((item) => item.id === id)
  if (at >= 0) toasts.splice(at, 1)
}
