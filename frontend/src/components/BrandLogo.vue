<script setup>
// AccountingPlus's compact identity: the AP+ mark (a vector, crisp at 28 px) or, large, the artwork's emblem, then the name and the subtitle. The name is text, not a picture: it stays sharp, it follows the
// theme, and screen readers read it. "ISP Accounting" and "Created by VIPServerTeam" are the brand's exact English words and are never translated.
defineProps({ size: { type: String, default: "sm" } })          // sm: sidebar · md: portal header · lg: sign-in
</script>

<template>
  <span class="brandlogo" :class="size" data-brand="logo">
    <img v-if="size === 'lg'" class="bl-emblem" src="/brand/emblem-280.png" width="112" height="112" alt="" />
    <img v-else class="bl-mark" src="/brand/ap-mark.svg" :width="size === 'md' ? 30 : 28" :height="size === 'md' ? 30 : 28" alt="" />
    <span class="bl-text">
      <b class="bl-name" dir="ltr">Accounting<i>Plus</i></b>
      <small class="bl-sub" dir="ltr">ISP Accounting</small>
    </span>
  </span>
</template>

<style scoped>
.brandlogo { display: inline-flex; align-items: center; gap: 10px; min-width: 0; color: var(--nav-ink-strong, var(--ink)); }
.bl-mark { flex: none; display: block; border-radius: 8px; }
.bl-text { display: grid; min-width: 0; line-height: 1.15; text-align: start; }
.bl-name { font-size: 15px; font-weight: 700; letter-spacing: .002em; white-space: nowrap; }
.bl-name i { font-style: normal; background: linear-gradient(90deg, #22d3ee, #8b5cf6); -webkit-background-clip: text; background-clip: text; color: transparent; }
.bl-sub { font-size: 12px; font-weight: 500; letter-spacing: .08em; color: var(--nav-label, var(--muted)); }          /* the exact words "ISP Accounting", not upper-cased */
.brandlogo.lg { flex-direction: column; gap: 6px; text-align: center; }
.brandlogo.lg .bl-text { text-align: center; justify-items: center; }
.brandlogo.lg .bl-name { font-size: 22px; }
.brandlogo.lg .bl-sub { font-size: 12px; }
.brandlogo.lg .bl-emblem { display: block; margin-block-end: -4px; }
</style>
