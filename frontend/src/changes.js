import { onBeforeUnmount } from "vue"

/** Item 13: run `reload` (debounced, never twice at once) after a successful change whose API path starts with one of `prefixes` (an array, or a function
 *  returning one). api() announces every change; a page subscribes only to what it shows, so nothing polls. */
export function onDataChanged(prefixes, reload) {
  let timer = 0
  let busy = false
  const listener = (event) => {
    const path = String(event.detail || "")
    const wanted = typeof prefixes === "function" ? prefixes() : prefixes
    if (!wanted.some((prefix) => prefix && path.startsWith(prefix))) return
    clearTimeout(timer)
    timer = setTimeout(async () => {
      if (busy) return
      busy = true
      try { await reload() } catch { /* the page keeps what it shows */ } finally { busy = false }
    }, 250)
  }
  window.addEventListener("ng:changed", listener)
  onBeforeUnmount(() => { clearTimeout(timer); window.removeEventListener("ng:changed", listener) })
}
