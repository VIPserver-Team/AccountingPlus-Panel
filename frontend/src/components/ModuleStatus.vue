<script setup>
// Settings -> Modules. One card per module: one state (evidence level from moduleStatus.js, lowered by what this installation holds right now),
// the counts the module's own read-only API gives this login, the next action, and the evidence folded away. Nothing turns a state green because a request succeeded.
import { computed, onMounted, ref } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { formatStamp } from "../format"
import { ASOF, GROUPS, MODULES, STATES, effectiveState, facts, failureLevel } from "../moduleStatus"
import StatusPill from "./StatusPill.vue"

const probes = ref({})
const key = (id) => id.replace("-import", "")
const tone = { verified: "verified", live: "online", partial: "partial", lab: "unverified", not_configured: "not_configured", failed: "failed", unavailable: "disabled" }

async function probeAll() {
  probes.value = {}
  const answers = {}                                     // one request per distinct endpoint (Sanaei, Shahan and RAS share /api/ras)
  await Promise.all(MODULES.map(async (module) => {
    try {
      answers[module.probe] ||= api(module.probe)
      const out = await answers[module.probe]
      probes.value = { ...probes.value, [module.id]: { facts: facts(module, out) } }
    } catch (exc) {
      probes.value = { ...probes.value, [module.id]: { failed: failureLevel(exc), code: exc.message } }
    }
  }))
}
const state = (module) => effectiveState(module, probes.value[module.id])
const counts = computed(() => Object.fromEntries(STATES.map((name) => [name, MODULES.filter((module) => state(module) === name).length])))
const checking = computed(() => MODULES.some((module) => !probes.value[module.id]))

function factText(module) {
  const probe = probes.value[module.id]
  if (!probe) return t("ms_live_checking")
  if (probe.failed === "unavailable") return t("ms_live_forbidden")
  if (probe.failed) return t("ms_live_err").replace("{code}", errorText(probe.code))
  const f = probe.facts
  if (module.panels) {
    const line = t("ms_f_panels").replace("{total}", f.total).replace("{operational}", f.operational).replace("{live}", f.live)
    return f.error ? line + " · " + t("ms_f_error").replace("{code}", errorText(f.error)) : line
  }
  let line = t("ms_f_" + key(module.id)).replace("{n}", f.count).replace("{active}", f.active ?? 0).replace("{verified}", f.verified ?? 0)
  if (module.latest && f.latest) line += " · " + t("ms_f_latest").replace("{at}", formatStamp(f.latest))
  return line
}
// The next action: what to do on the module's own page (add the first one, fix the error, or open it).
const actionText = (module) => t(state(module) === "not_configured" ? "ms_next_" + key(module.id) : state(module) === "failed" ? "ms_next_fix" : "ms_next_open")

onMounted(probeAll)
</script>

<template>
  <section class="stack" data-testid="module-status">
    <div class="ms-head">
      <p class="muted ms-lead">{{ t('ms_lead') }} <b>{{ t('ms_asof').replace('{date}', '') }}<bdi dir="ltr">{{ ASOF }}</bdi></b></p>
      <button type="button" class="quiet" data-action="recheck-modules" :disabled="checking" @click="probeAll">{{ t('ms_recheck') }}</button>
    </div>
    <ul class="ms-summary" data-block="module-summary">
      <li v-for="name in STATES.filter((s) => counts[s])" :key="name" :data-summary="name"><StatusPill :state="tone[name]" :label="t('ms_l_' + name)" /> <b>{{ counts[name] }}</b></li>
    </ul>
    <section v-for="group in GROUPS" :key="group" class="ms-group" :data-group="group">
      <h3>{{ t('ms_g_' + group) }}</h3>
      <div class="ms-grid">
        <article v-for="module in MODULES.filter((m) => m.group === group)" :key="module.id" class="ms-card" :data-module="module.id" :data-state="state(module) || 'checking'">
          <header class="ms-top">
            <span class="ms-name">{{ t('ms_n_' + key(module.id)) }} <code dir="ltr">{{ module.id }}</code></span>
            <StatusPill v-if="state(module)" :state="tone[state(module)]" :label="t('ms_l_' + state(module))" />
            <span v-else class="muted">{{ t('ms_live_checking') }}</span>
          </header>
          <div class="ms-mid">
            <p class="ms-facts" data-col="live">{{ factText(module) }}</p>
            <RouterLink v-if="state(module) && state(module) !== 'unavailable'" class="btn ms-act" :class="{ primary: ['not_configured', 'failed'].includes(state(module)) }" :to="module.route" data-action="module-next">{{ actionText(module) }}</RouterLink>
          </div>
          <div class="ms-foot">
            <details class="ms-why"><summary>{{ t('ms_evidence') }}</summary>
              <p>{{ t('ms_' + key(module.id) + '_what') }}</p>
              <p><b>{{ t('ms_proof') }}:</b> {{ t('ms_' + key(module.id) + '_proof') }}</p>
              <p><b>{{ t('ms_gap') }}:</b> {{ t('ms_' + key(module.id) + '_gap') }}</p>
              <p class="muted">{{ t('ms_level_is') }} {{ t('ms_l_' + module.level) }}: {{ t('ms_lv_' + module.level) }}</p>
            </details>
          </div>
        </article>
      </div>
    </section>
    <details class="ms-legend-wrap"><summary>{{ t('ms_legend') }}</summary>
      <dl class="ms-legend"><template v-for="name in STATES" :key="name"><dt>{{ t('ms_l_' + name) }}</dt><dd>{{ t('ms_lv_' + name) }}</dd></template></dl>
    </details>
  </section>
</template>

<style>
.ms-head { display: flex; gap: 10px; align-items: flex-start; justify-content: space-between; flex-wrap: wrap; }
.ms-lead { margin: 0; flex: 1 1 320px; }
.ms-summary { display: flex; flex-wrap: wrap; gap: 6px 14px; list-style: none; margin: 0; padding: 0; }
.ms-summary li { display: inline-flex; align-items: center; gap: 6px; }
.ms-group h3 { font-size: 14px; margin: 6px 0 8px; color: var(--ink-2); }
.ms-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(100%, 280px), 1fr)); gap: 10px; }
.ms-card { border: 1px solid var(--line); border-radius: 10px; padding: 8px 12px; display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.ms-card[data-state="failed"] { border-color: var(--bad, #d33); }
.ms-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.ms-name { font-weight: 650; }
.ms-name code { font-size: 11px; color: var(--ink-2); margin-inline-start: 4px; }
.ms-mid { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.ms-facts { margin: 0; font-size: 13px; color: var(--ink-2); overflow-wrap: anywhere; flex: 1 1 auto; min-width: 0; }
.ms-foot { margin-block-start: auto; }
.ms-act { min-height: 32px; padding: 0 12px; font-size: 13px; flex: 0 0 auto; white-space: nowrap; }
.ms-why { min-width: 0; font-size: 13px; }
.ms-why summary { cursor: pointer; color: var(--ink-2); min-height: 28px; display: flex; align-items: center; }
.ms-why p { margin: 4px 0; overflow-wrap: anywhere; }
.ms-legend { display: grid; grid-template-columns: max-content 1fr; gap: 2px 14px; margin: 6px 0 0; font-size: 13px; }
.ms-legend dt { font-weight: 650; }
.ms-legend dd { margin: 0; }
@media (max-width: 560px) { .ms-legend { grid-template-columns: 1fr; } .ms-legend dd { margin-block-end: 6px; } }
</style>
