// Every dialog is a .dialog-backdrop added to the page. Whatever its own component does, keyboard focus must end up inside it (so Escape and Tab act on the dialog, not on the page
// behind it) and go back to what opened it when it closes. A dialog that focuses a field itself keeps that field: this only acts when focus is still outside after it has opened.
const opener = new WeakMap()

export function watchDialogs() {
  new MutationObserver((records) => {
    for (const record of records) {
      for (const node of record.addedNodes) {
        if (!(node instanceof HTMLElement) || !node.classList.contains("dialog-backdrop")) continue
        opener.set(node, document.activeElement)
        setTimeout(() => {
          const box = node.querySelector(".dialog")
          if (box && !box.contains(document.activeElement)) { box.tabIndex = -1; box.focus({ preventScroll: true }) }
        }, 0)
      }
      for (const node of record.removedNodes) {
        const back = opener.get(node)
        if (back && back.isConnected && back.focus) back.focus({ preventScroll: true })
      }
    }
  }).observe(document.body, { childList: true, subtree: true })
}
