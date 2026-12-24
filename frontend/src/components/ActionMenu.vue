<script setup>
// A "More" menu that is never trapped by a table. The menu is rendered in <body> (a portal) and positioned with `position: fixed` from the trigger's rectangle, so no scrolling or clipping
// ancestor (a .table-wrap, a dialog body, a card) can cut it off or make it scroll. It flips above the trigger when there is no room below, stays inside the viewport, follows the trigger
// while the page scrolls, closes on Escape, on a click outside, on Tab and when the trigger leaves the screen, and is a real menu for the keyboard: Arrow keys, Home and End move between
// its items, Escape and choosing an item put focus back on the trigger. Items are the caller's own buttons or links, each marked role="menuitem".
import { nextTick, onBeforeUnmount, ref } from "vue"
import { placeMenu } from "../menuPlacement"
import Icon from "./Icon.vue"

const props = defineProps({ label: { type: String, required: true }, aria: { type: String, default: "" }, name: { type: String, default: "" } })
const emit = defineEmits(["toggle"])

const open = ref(false)
const placed = ref(false)
const trigger = ref(null)
const menu = ref(null)
const pos = ref({ left: 0, top: 0, maxHeight: null, maxWidth: null, side: "below" })
const id = "am-" + Math.random().toString(36).slice(2, 9)
let frame = 0

const items = () => (menu.value ? [...menu.value.querySelectorAll('[role="menuitem"]:not([disabled]):not([aria-disabled="true"])')] : [])

function place() {
  if (!open.value || !trigger.value || !menu.value) return
  const t = trigger.value.getBoundingClientRect()
  const view = { width: document.documentElement.clientWidth, height: window.innerHeight }
  if (t.bottom < 0 || t.top > view.height || t.right < 0 || t.left > view.width) { close(false); return }          // the trigger scrolled out of sight: the menu goes with it
  const scrolled = menu.value.scrollTop
  menu.value.style.maxHeight = menu.value.style.maxWidth = ""                                                       // measure the natural size, then cap it only when it cannot fit
  const rtl = getComputedStyle(trigger.value).direction === "rtl"
  pos.value = placeMenu(t, { width: menu.value.offsetWidth, height: menu.value.offsetHeight }, view, { rtl })
  menu.value.style.maxHeight = pos.value.maxHeight ? pos.value.maxHeight + "px" : ""
  menu.value.style.maxWidth = pos.value.maxWidth ? pos.value.maxWidth + "px" : ""
  menu.value.scrollTop = scrolled
  placed.value = true
}
const schedule = () => { cancelAnimationFrame(frame); frame = requestAnimationFrame(place) }
const onScroll = (event) => { if (!(menu.value && menu.value.contains(event.target))) schedule() }          // scrolling INSIDE a capped menu must not re-measure it (that would reset its own scroll position)

function onOutside(event) {
  if (trigger.value?.contains(event.target) || menu.value?.contains(event.target)) return
  close(false)
}
function onKey(event) {
  if (event.key === "Escape") { event.preventDefault(); event.stopPropagation(); close(true); return }
  if (event.key === "Tab") { close(true); return }                       // focus goes back to the trigger, then Tab moves on from there
  const list = items()
  if (!list.length || !["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) return
  event.preventDefault()
  const at = list.indexOf(document.activeElement)
  const next = event.key === "Home" ? 0 : event.key === "End" ? list.length - 1 : event.key === "ArrowDown" ? (at + 1) % list.length : (at <= 0 ? list.length - 1 : at - 1)
  list[next].focus()
}
function listen(on) {
  const act = on ? "addEventListener" : "removeEventListener"
  document[act]("pointerdown", onOutside, true)
  document[act]("keydown", onKey, true)
  window[act]("resize", schedule)
  window[act]("scroll", onScroll, true)                                   // capture: the page AND any scrolling container around the trigger
}

async function show(focus = "first") {
  open.value = true
  placed.value = false
  emit("toggle", true)
  listen(true)
  await nextTick()
  place()
  await nextTick()
  const list = items()
  const target = focus === "last" ? list[list.length - 1] : list[0]
  if (target) target.focus({ preventScroll: true })
}
function close(refocus) {
  if (!open.value) return
  open.value = false
  placed.value = false
  listen(false)
  cancelAnimationFrame(frame)
  emit("toggle", false)
  if (refocus && trigger.value) trigger.value.focus({ preventScroll: true })
}
const toggle = () => (open.value ? close(true) : show())
function onTriggerKey(event) {
  if (event.key === "ArrowDown") { event.preventDefault(); if (!open.value) show("first") }
  else if (event.key === "ArrowUp") { event.preventDefault(); if (!open.value) show("last") }
}
// Choosing an item: focus goes to the trigger BEFORE the item's own handler runs (capture phase), so a dialog the item opens remembers the trigger and gives focus back to it when it
// closes (a real click lets Vue flush between the two listeners, so doing it afterwards would hand the dialog a detached item and then steal focus from its first field).
// The menu itself closes after the item's handler (bubble phase), without touching focus.
const chosen = (event) => event.target.closest('[role="menuitem"]')
const onMenuClickCapture = (event) => { if (chosen(event) && trigger.value) trigger.value.focus({ preventScroll: true }) }
const onMenuClick = (event) => { if (chosen(event)) close(false) }

onBeforeUnmount(() => { listen(false); cancelAnimationFrame(frame) })
</script>

<template>
  <span class="am">
    <button ref="trigger" type="button" class="am-trigger outline" data-action="more" :class="{ on: open }" aria-haspopup="menu" :aria-expanded="open ? 'true' : 'false'" :aria-controls="open ? id : null" :aria-label="aria || label" @click="toggle" @keydown="onTriggerKey">
      <span>{{ label }}</span><Icon name="down" :size="14" class="am-chev" />
    </button>
    <Teleport to="body">
      <div v-if="open" :id="id" ref="menu" class="menu am-menu" role="menu" :aria-label="aria || label" :data-menu-for="name" :data-side="pos.side"
           :style="{ left: pos.left + 'px', top: pos.top + 'px', visibility: placed ? 'visible' : 'hidden' }" @click.capture="onMenuClickCapture" @click="onMenuClick">
        <slot />
      </div>
    </Teleport>
  </span>
</template>

<style>
/* not scoped: the menu lives in <body>, outside this component's element. Every selector is prefixed am- so nothing else is touched. */
.am { display: inline-flex; flex: none; }
.am-trigger { gap: 6px; }
.am-trigger .am-chev { transition: transform .15s ease; }
.am-trigger.on { border-color: var(--accent); }
.am-trigger.on .am-chev { transform: rotate(180deg); }
.menu.am-menu { position: fixed; inset: auto; z-index: 900; display: grid; gap: 2px; min-width: 200px; overflow-y: auto; overscroll-behavior: contain; box-sizing: border-box; }
.am-menu .am-item { display: flex; align-items: center; justify-content: flex-start; gap: 10px; inline-size: 100%; min-height: 40px; padding: 8px 12px; border: 0; border-radius: var(--radius-sm); background: transparent; color: var(--ink); font-weight: 500; text-align: start; text-decoration: none; white-space: nowrap; }
.am-menu .am-item:hover, .am-menu .am-item:focus-visible { background: var(--surface-3); color: var(--ink); text-decoration: none; }
.am-menu .am-item:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }
.am-menu .am-item[disabled] { opacity: .5; cursor: not-allowed; }
.am-menu .am-item.danger { color: var(--bad); }
.am-menu .am-item.danger:hover, .am-menu .am-item.danger:focus-visible { background: var(--bad-bg); color: var(--bad); }
.am-menu .am-sep { block-size: 1px; margin: 4px 2px; background: var(--line); }
@media (pointer: coarse), (max-width: 700px) { .am-menu .am-item { min-height: 44px; } }
@media (prefers-reduced-motion: reduce) { .am-trigger .am-chev { transition: none; } .menu.am-menu { animation: none; } }
</style>
