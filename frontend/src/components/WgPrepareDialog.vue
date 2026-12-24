<script setup>
// Prepare WireGuard on one router: read-only inspection first, then a short plain list of what will be created and reused, then ONE confirmation. If the router's own routing
// cannot be recognised, one specific decision is asked (which tunnel table carries customers); it is remembered. Nothing is written before the confirmation.
import { computed, onMounted, ref } from "vue"
import { post } from "../manage"
import { wgProblem, ws } from "../wgSimple"
import Icon from "./Icon.vue"

const props = defineProps({ server: { type: Object, required: true } })
const emit = defineEmits(["done", "cancel"])

const step = ref("checking")           // checking | plan | blocked | choose | applying | result | failed
const reply = ref(null)                // the last plan answer from the server
const picked = ref("")                 // "table:<name>" or "main"
const result = ref(null)
const message = ref("")
const base = "/api/wireguard/mikrotiks/" + props.server.id

const plan = computed(() => reply.value?.plan || null)
const lines = computed(() => (plan.value ? plan.value.actions.map(line) : []))
const need = computed(() => plan.value?.choice_needed || null)
const peersNote = computed(() => {
  const p = plan.value?.peers
  return p && p.add + p.update > 0 ? ws("peersPlaced", { n: p.add + p.update }) : ""
})
const egressNote = computed(() => {
  const e = plan.value?.egress
  if (!e || !e.interfaces?.length) return ""
  return ws(e.confirmed_uplink ? "egressUplink" : "egressUses", { interfaces: e.interfaces.join(", ") }) + (e.inactive ? " " + ws("egressInactive") : "")
})
const nothing = computed(() => plan.value && plan.value.writes === 0)
// The router's own routing rules that stay as they are, and why each one cannot change where WireGuard customers go.
const kept = computed(() => (plan.value?.egress?.kept_rules || []).map((r) => ws("conflictRule", { id: r.id, rule: ruleText(r) }) + " — "
  + ws("kept_" + r.why, { interface: r.interface || "", mark: r["routing-mark"] || "", table: r.table || "" })))
const RULE_KEYS = ["src-address", "dst-address", "interface", "routing-mark", "min-prefix", "action", "table", "comment"]
function ruleText(r) { return RULE_KEYS.filter((k) => r[k]).map((k) => k + "=" + r[k]).join(" ") }
// The one rule in the way, in the Owner's words, with what it does to WireGuard customers.
function conflict(b) {
  const r = b.detail?.rule
  if (!r) return []
  const part = ws(r.partial ? "part_some" : "part_all")
  const effect = r.effect === "routes_elsewhere" ? ws("conflict_routes_elsewhere", { part, pool: plan.value.pool, table: r.table || "main" })
    : ws("conflict_blocks_traffic", { part, pool: plan.value.pool, action: r.action || "drop" })
  return [ws("conflictRule", { id: r.id, rule: ruleText(r) }), effect, ws("conflictFix")]
}
// What the router read-back proved, in the Owner's words. Traffic from a real client is never claimed here.
const checks = computed(() => {
  const r = result.value
  if (!r || r.status !== "READY") return []
  const e = r.server?.egress_summary
  const list = [ws("res_interface"), ws("res_firewall")]
  list.push(e && e.pattern !== "plain_main" && e.interfaces?.length ? ws("res_egress", { interfaces: e.interfaces.join(", ") }) : ws("res_egress_main"))
  list.push(ws("res_peers", { synced: r.server?.peers_synced ?? 0, total: r.server?.peers ?? 0 }))
  list.push(ws("res_traffic"))
  return list
})

function line(a) {
  const tables = (plan.value?.egress?.tables || []).join(", ")
  if (a.kind === "interface") return ws("a_interface_" + a.action, { name: a.name, port: a.port })
  if (a.kind === "address") return ws("a_address_" + a.action, { address: a.address })
  if (a.kind === "filter") return a.action === "reuse" ? ws("a_filter_reuse") : ws("a_filter_" + a.role.replace("-", "_"), { port: plan.value.port })
  if (a.kind === "nat") return ws("a_nat_" + a.action, { pool: plan.value.pool })
  if (a.action === "covered") return ws("a_egress_covered", { rule: a.covered_by?.id || "", tables })
  return a.action === "reuse" && a.pattern !== "plain_main" ? ws("a_egress_reuse") : ws("a_egress_" + a.pattern, { tables })
}
function take(answer) {
  reply.value = answer
  if (answer.status === "PLAN") step.value = "plan"
  else if (answer.status === "BLOCKED") {
    step.value = answer.plan?.choice_needed ? "choose" : "blocked"
  } else if (answer.status === "UNSUPPORTED") { step.value = "failed"; message.value = ws("notRouterOs7", { version: answer.routeros_version || "" }) }
  else if (answer.status === "NEEDS_BOOTSTRAP") { step.value = "failed"; message.value = wgProblem("needs_bootstrap") }
  else { step.value = "failed"; message.value = wgProblem(answer.error) }
}
async function inspect() {
  step.value = "checking"
  try { take(await post(base + "/prepare/plan")) } catch (exc) { step.value = "failed"; message.value = wgProblem(exc.message) }
}
onMounted(inspect)

async function choose() {
  step.value = "checking"
  const body = picked.value === "main" ? { kind: "main" } : { kind: "table", table: picked.value.slice(6) }
  try { take(await post(base + "/egress", body)) } catch (exc) { step.value = "failed"; message.value = wgProblem(exc.message) }
}
async function confirm() {
  step.value = "applying"
  try {
    const answer = await post(base + "/prepare/apply", { plan_hash: plan.value.hash, confirm: true })
    if (answer.status === "READY" || answer.status === "NEEDS_SYNC") { result.value = answer; step.value = "result"; return }
    if (answer.status === "ROLLED_BACK") { step.value = "failed"; message.value = ws("rolledBack") + " " + wgProblem(answer.error); return }
    if (answer.status === "PLAN_CHANGED") { reply.value = { ...answer, status: "PLAN" }; step.value = "plan"; message.value = ws("planChanged"); return }
    take(answer)
  } catch (exc) { step.value = "failed"; message.value = wgProblem(exc.message) }
}
</script>

<template>
  <Teleport to="body">
    <div class="dialog-backdrop" @mousedown.self="emit('cancel')">
      <div class="dialog wg-wide" role="dialog" aria-modal="true" data-dialog="wg-prepare" @keydown.esc="emit('cancel')">
        <h2 class="dialog-title">{{ ws('prepareTitle') }} — {{ server.name }}</h2>
        <div class="dialog-body">
          <p v-if="step === 'checking' || step === 'applying'" class="hint" data-block="wg-prepare-working"><Icon name="refresh" :size="14" /> {{ step === 'checking' ? ws('checking') : ws('preparing') }}</p>

          <template v-if="step === 'plan'">
            <p v-if="message" class="notice"><Icon name="alert" :size="16" />{{ message }}</p>
            <p v-if="nothing" class="ok" data-block="wg-nothing"><Icon name="check" :size="16" />{{ ws('nothingToChange') }}</p>
            <p v-else><b>{{ ws('willDo') }}</b></p>
            <ul data-block="wg-prepare-plan"><li v-for="(text, i) in lines" :key="i">{{ text }}</li></ul>
            <p v-if="egressNote" data-block="wg-egress-note"><Icon name="router" :size="14" /> {{ egressNote }}</p>
            <div v-if="kept.length" class="hint" data-block="wg-kept-rules"><b>{{ ws('keptTitle') }}</b><ul><li v-for="(text, i) in kept" :key="i"><bdi>{{ text }}</bdi></li></ul></div>
            <p v-if="peersNote" class="hint">{{ peersNote }}</p>
            <p class="hint">{{ ws('notChanged') }}</p>
          </template>

          <template v-if="step === 'blocked'">
            <template v-for="b in plan.blockers" :key="b.code"><p class="error" role="alert" data-block="wg-blocker"><Icon name="alert" :size="16" />{{ wgProblem(b.code) }}</p>
              <ul v-if="b.detail?.rule" data-block="wg-conflict"><li v-for="(text, i) in conflict(b)" :key="i"><bdi>{{ text }}</bdi></li></ul></template>
          </template>

          <template v-if="step === 'choose'">
            <template v-for="b in plan.blockers" :key="b.code"><p class="notice" data-block="wg-blocker"><Icon name="alert" :size="16" />{{ wgProblem(b.code) }}</p>
              <ul v-if="b.detail?.rule" data-block="wg-conflict"><li v-for="(text, i) in conflict(b)" :key="i"><bdi>{{ text }}</bdi></li></ul></template>
            <div class="wg-card" data-block="wg-choose">
              <b>{{ ws('chooseTitle') }}</b>
              <p class="hint">{{ need.options.length ? ws('chooseWhy') : ws('chooseUplinkWhy') }}</p>
              <label v-for="o in need.options" :key="o.table" class="wg-choice"><input v-model="picked" type="radio" name="egress" :value="'table:' + o.table" :data-field="'wg-choice-' + o.table" />
                <span>{{ ws('chooseTable', { table: o.table, interfaces: o.interfaces.join(', ') }) }}<template v-if="o.active === false"> — {{ ws('noActiveRoute') }}</template></span></label>
              <label v-if="need.allow_uplink" class="wg-choice"><input v-model="picked" type="radio" name="egress" value="main" data-field="wg-choice-main" /><span>{{ ws('chooseUplink') }}</span></label>
            </div>
          </template>

          <template v-if="step === 'result'">
            <p v-if="result.status === 'READY'" class="ok" data-block="wg-ready"><Icon name="check" :size="16" />{{ ws('ready') }}</p>
            <p v-else class="notice" data-block="wg-needs-sync"><Icon name="alert" :size="16" />{{ ws('needsSync') }}</p>
            <ul v-if="checks.length" data-block="wg-ready-checks"><li v-for="(text, i) in checks" :key="i">{{ text }}</li></ul>
            <p class="hint">{{ ws('readyNote') }}</p>
          </template>

          <p v-if="step === 'failed'" class="error" role="alert" data-block="wg-prepare-failed"><Icon name="alert" :size="16" />{{ message }}</p>
        </div>
        <div class="dialog-actions">
          <button v-if="step !== 'result'" type="button" data-action="cancel" @click="emit('cancel')">{{ ws('cancel') }}</button>
          <span class="spacer" />
          <button v-if="step === 'plan'" type="button" class="primary" data-action="wg-confirm" @click="confirm">{{ ws('confirmPrepare') }}</button>
          <button v-if="step === 'choose'" type="button" class="primary" :disabled="!picked" data-action="wg-choose" @click="choose">{{ ws('chooseButton') }}</button>
          <button v-if="step === 'blocked' || step === 'failed'" type="button" data-action="wg-recheck" @click="inspect">{{ ws('prepareAgain') }}</button>
          <button v-if="step === 'result'" type="button" class="primary" data-action="wg-prepare-close" @click="emit('done')">{{ ws('ok') }}</button>
        </div>
      </div>
    </div>
  </Teleport>
</template>

<style scoped>
.wg-wide { width: min(640px, 100%); }
.wg-card { display: grid; gap: 8px; padding: 10px 12px; background: var(--info-bg); border: 1px solid var(--line); border-radius: var(--radius-sm); }
.wg-choice { display: flex; gap: 8px; align-items: flex-start; cursor: pointer; }
</style>
