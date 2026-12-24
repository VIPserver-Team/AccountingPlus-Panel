<script setup>
// One icon family: 24px grid, 1.7px round strokes, currentColor. Paths are separated by "|".
const props = defineProps({ name: { type: String, required: true }, size: { type: Number, default: 18 } })
const paths = {
  dashboard: "M4 4h7v7H4z|M13 4h7v4h-7z|M13 10h7v10h-7z|M4 13h7v7H4z",
  users: "M16 19v-1.5a3.5 3.5 0 0 0-3.5-3.5h-4A3.5 3.5 0 0 0 5 17.5V19|M10.5 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6|M19 19v-1a3 3 0 0 0-2.2-2.9|M15.5 5.2a3 3 0 0 1 0 5.6",
  user: "M18 20v-1.5a4 4 0 0 0-4-4h-4a4 4 0 0 0-4 4V20|M12 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7",
  group: "M12 4 3.5 8.5 12 13l8.5-4.5z|M3.5 12.5 12 17l8.5-4.5|M3.5 16.5 12 21l8.5-4.5",
  online: "M3 12h4l2.5-6 4 12L16 12h5",
  reports: "M5 20V10|M12 20V4|M19 20v-7",
  shield: "M12 3 4.5 6v5.5c0 4.4 3 7.6 7.5 9.5 4.5-1.9 7.5-5.1 7.5-9.5V6z|m9 12 2 2 4-4",
  tree: "M10 4h4v4h-4z|M3 16h4v4H3z|M17 16h4v4h-4z|M12 8v4|M5 16v-2a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v2",
  wallet: "M4 7.5A2.5 2.5 0 0 1 6.5 5H18v3|M4 7.5V17a2 2 0 0 0 2 2h13a1 1 0 0 0 1-1V9a1 1 0 0 0-1-1H6.5A2.5 2.5 0 0 1 4 7.5z|M16 13.5h.01",
  tag: "M3.5 12.2V4.5h7.7l9 9a1.5 1.5 0 0 1 0 2.1l-5.6 5.6a1.5 1.5 0 0 1-2.1 0z|M8 8.5h.01",
  router: "M4 14h16v5H4z|M7.5 16.5h.01|M11 16.5h.01|M8 14 6 10|M16 14l2-4|M12 14V8",
  server: "M4 5h16v6H4z|M4 13h16v6H4z|M8 8h.01|M8 16h.01",
  phone: "M8 3h8a1 1 0 0 1 1 1v16a1 1 0 0 1-1 1H8a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z|M11 18h2",
  globe: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z|M3 12h18|M12 3c2.5 2.5 3.7 5.5 3.7 9S14.5 18.5 12 21c-2.5-2.5-3.7-5.5-3.7-9S9.5 5.5 12 3z",
  lock: "M7 11V8a5 5 0 0 1 10 0v3|M6 11h12v9H6z",
  swap: "M5 8h12l-3-3|M19 16H7l3 3",
  audit: "M7 3h7l4 4v14H7z|M14 3v4h4|M10 12h5|M10 16h5",
  archive: "M4 6h16v4H4z|M5.5 10v9h13v-9|M10 14h4",
  sliders: "M4 7h10|M18 7h2|M4 17h2|M10 17h10|M14 4v6|M6 14v6",
  search: "M10.5 17a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13z|M20 20l-4.2-4.2",
  plus: "M12 5v14|M5 12h14",
  sun: "M12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8z|M12 3v2|M12 19v2|M3 12h2|M19 12h2|M5.6 5.6 7 7|M17 17l1.4 1.4|M5.6 18.4 7 17|M17 7l1.4-1.4",
  moon: "M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z",
  logout: "M10 4H5v16h5|M14 8l4 4-4 4|M18 12H9",
  chevron: "m9 6 6 6-6 6",
  down: "m6 9 6 6 6-6",
  menu: "M4 7h16|M4 12h16|M4 17h16",
  x: "M6 6l12 12|M18 6 6 18",
  check: "m5 12.5 4.5 4.5L19 7.5",
  alert: "M12 4 3 19.5h18z|M12 10v4.5|M12 17.2h.01",
  clock: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z|M12 7v5l3 2",
  refresh: "M20 11a8 8 0 0 0-14.5-3.5L4 9|M4 4v5h5|M4 13a8 8 0 0 0 14.5 3.5L20 15|M20 20v-5h-5",
  dot: "M12 15.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7z",
  ring: "M12 18a6 6 0 1 0 0-12 6 6 0 0 0 0 12z",
  ban: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z|M5.6 5.6l12.8 12.8",
  download: "M12 4v11|M7 11l5 5 5-5|M5 20h14",
  copy: "M9 9h10v11H9z|M5 15V4h10",
  edit: "M4 20h4L19 9l-4-4L4 16z|M13.5 6.5l4 4",
  eye: "M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z|M12 14.8a2.8 2.8 0 1 0 0-5.6 2.8 2.8 0 0 0 0 5.6",
  key: "M14.5 9.5a4 4 0 1 1-1.2 2.8L4 21v-3l2-2v-2l2-2h2l1.3-1.3",
  list: "M8 6h12|M8 12h12|M8 18h12|M4 6h.01|M4 12h.01|M4 18h.01",
  columns: "M4 5h16v14H4z|M9.5 5v14|M14.5 5v14",
  trash: "M5 7h14|M10 7V5h4v2|M7 7l1 13h8l1-13|M10 11v5|M14 11v5",
  info: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z|M12 11v5|M12 8h.01",
  more: "M12 6h.01|M12 12h.01|M12 18h.01",
}
</script>

<template>
  <svg :width="props.size" :height="props.size" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
    <path v-for="(d, index) in (paths[props.name] || paths.dot).split('|')" :key="index" :d="d" />
  </svg>
</template>
