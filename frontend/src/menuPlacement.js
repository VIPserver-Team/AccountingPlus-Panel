// Where a pop-up menu goes. Pure (rectangles in, a position out) so the browser-free unit test can check every edge. All numbers are viewport pixels, as getBoundingClientRect() gives them.
// The menu opens BELOW its trigger, aligned to the trigger's END edge (right in LTR, left in RTL). With no room below it flips ABOVE; with room in neither it opens BESIDE the trigger, kept
// inside the viewport; a menu taller or wider than the viewport itself is capped (maxHeight / maxWidth) so it scrolls inside its own box and never leaves the screen.
export const MARGIN = 8       // the closest a menu comes to a viewport edge
export const GAP = 6          // the space between the trigger and the menu

export function placeMenu(trigger, menu, view, { rtl = false, gap = GAP, margin = MARGIN } = {}) {
  const maxWidth = Math.max(0, view.width - 2 * margin)
  const maxHeight = Math.max(0, view.height - 2 * margin)
  const width = Math.min(menu.width, maxWidth)
  const height = Math.min(menu.height, maxHeight)
  const clampX = (left) => Math.min(Math.max(left, margin), view.width - margin - width)
  const clampY = (top) => Math.min(Math.max(top, margin), view.height - margin - height)
  const out = (left, top, side) => ({ left: Math.round(clampX(left)), top: Math.round(clampY(top)), side, maxHeight: menu.height > maxHeight ? maxHeight : null, maxWidth: menu.width > maxWidth ? maxWidth : null })

  const below = view.height - trigger.bottom - gap - margin
  const above = trigger.top - gap - margin
  const alignEnd = rtl ? trigger.left : trigger.right - width
  if (height <= below) return out(alignEnd, trigger.bottom + gap, "below")
  if (height <= above) return out(alignEnd, trigger.top - gap - height, "above")
  // neither fits: beside the trigger, on the side the row's content is (start side), else the other
  const toStart = rtl ? trigger.right + gap : trigger.left - gap - width
  const toEnd = rtl ? trigger.left - gap - width : trigger.right + gap
  const startFits = toStart >= margin && toStart + width <= view.width - margin
  const endFits = toEnd >= margin && toEnd + width <= view.width - margin
  const left = startFits ? toStart : endFits ? toEnd : alignEnd
  return out(left, trigger.top + trigger.height / 2 - height / 2, "beside")
}
