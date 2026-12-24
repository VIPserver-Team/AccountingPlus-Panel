<script setup>
// Settings → Appearance: the five presets and System as small preview cards. A card draws its own theme with the same tokens the panel uses (data-theme-preview), so what you
// see is what you get; picking one shows it at once, remembers it in this browser and saves it on the administrator's account.
import { THEMES, choice, pick, savePreference } from "../themes"
import { SCALES, scaleChoice, setScale } from "../uiScale"
import { calendarMode, setCalendar } from "../format"
const chooseScale = (value) => { setScale(value); savePreference("ui_scale", value) }
const chooseCalendar = (value) => { setCalendar(value); savePreference("calendar", value) }
import { t } from "../i18n"
import Icon from "./Icon.vue"

const options = [{ id: "system", name: "th_system", note: "th_system_note" }, ...THEMES]
</script>

<template>
  <div class="theme-picker" role="radiogroup" :aria-label="t('ap_title')" data-section="appearance">
    <button v-for="item in options" :key="item.id" type="button" class="theme-card" :class="{ on: choice === item.id }" role="radio"
            :aria-checked="choice === item.id" :data-theme-option="item.id" @click="pick(item.id)">
      <span v-if="item.id !== 'system'" class="tp-mini" :data-theme-preview="item.id" aria-hidden="true">
        <i class="tp-nav"><b /><b /><b /></i>
        <span class="tp-body"><i class="tp-bar" /><i class="tp-line" /><i class="tp-line short" /><span class="tp-row"><i class="tp-btn" /><i class="tp-pill good" /><i class="tp-pill warn" /><i class="tp-pill bad" /></span></span>
      </span>
      <span v-else class="tp-mini tp-split" aria-hidden="true">
        <span class="tp-half" data-theme-preview="midnight"><i class="tp-nav"><b /><b /></i><span class="tp-body"><i class="tp-bar" /><i class="tp-line" /><span class="tp-row"><i class="tp-btn" /></span></span></span>
        <span class="tp-half" data-theme-preview="pearl"><i class="tp-nav"><b /><b /></i><span class="tp-body"><i class="tp-bar" /><i class="tp-line" /><span class="tp-row"><i class="tp-btn" /></span></span></span>
      </span>
      <span class="tp-name">{{ t(item.name) }}<Icon v-if="choice === item.id" name="check" :size="14" /></span>
      <small class="tp-note">{{ t(item.note) }}</small>
    </button>
  </div>
  <div class="row tp-prefs" data-section="display-preferences">
    <label class="field"><span>{{ t('ap_scale') }}</span>
      <select :value="scaleChoice" data-field="ui-scale" @change="chooseScale($event.target.value)"><option v-for="s in SCALES" :key="s" :value="s">{{ s === 'auto' ? t('ap_scaleAuto') : s + '%' }}</option></select></label>
    <label class="field"><span>{{ t('ap_calendar') }}</span>
      <select :value="calendarMode" data-field="calendar" @change="chooseCalendar($event.target.value)"><option value="jalali">{{ t('ap_jalali') }}</option><option value="gregorian">{{ t('ap_gregorian') }}</option></select></label>
  </div>
</template>

<style scoped>
.theme-picker { display: grid; grid-template-columns: repeat(auto-fill, minmax(168px, 1fr)); gap: 12px; }
.theme-card { display: grid; gap: 4px; align-content: start; text-align: start; padding: 10px; height: auto; white-space: normal; background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); }
.theme-card:hover { border-color: var(--accent-line); background: var(--surface-2); }
.theme-card.on { border-color: var(--accent); box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 22%, transparent); }
.tp-name { display: flex; align-items: center; gap: 6px; font-weight: 650; color: var(--ink); margin-block-start: 6px; }
.tp-name svg { color: var(--accent); }
.tp-note { color: var(--ink-3); font-size: 12.5px; line-height: 1.35; }
/* the preview: a miniature panel drawn from the tokens of ITS theme */
.tp-mini { display: grid; grid-template-columns: 22px minmax(0, 1fr); height: 78px; border-radius: 8px; overflow: hidden; border: 1px solid var(--line); background: var(--bg); }
.tp-split { grid-template-columns: 1fr 1fr; background: transparent; }
.tp-half { display: grid; grid-template-columns: 16px minmax(0, 1fr); background: var(--bg); }
.tp-nav { display: grid; align-content: start; gap: 4px; padding: 7px 4px; background: var(--nav-bg); border-inline-end: 1px solid var(--nav-line); }
.tp-nav b { display: block; height: 4px; border-radius: 2px; background: var(--nav-label); opacity: .7; }
.tp-nav b:first-child { background: var(--accent); opacity: 1; }
.tp-body { display: grid; align-content: start; gap: 5px; padding: 7px 8px; min-width: 0; }
.tp-bar { display: block; height: 7px; width: 55%; border-radius: 3px; background: var(--ink); opacity: .85; }
.tp-line { display: block; height: 5px; border-radius: 3px; background: var(--line-strong); }
.tp-line.short { width: 60%; }
.tp-row { display: flex; align-items: center; gap: 4px; margin-block-start: 2px; }
.tp-btn { display: block; width: 26px; height: 9px; border-radius: 3px; background: var(--accent); }
.tp-pill { display: block; width: 14px; height: 7px; border-radius: 4px; }
.tp-pill.good { background: var(--good-dot); } .tp-pill.warn { background: var(--warn-dot); } .tp-pill.bad { background: var(--bad-dot); }
</style>
