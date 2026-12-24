<script setup>
// Add a Telegram bot step by step (item 21). Each step is a real backend call and must pass before the next one opens; a failed step names its reason and is
// retried in place. The emergency VPN steps appear only when the Administrator has a named emergency profile; nothing else is shown that is not needed.
// The token is sent once and never kept on screen. A bot whose later step fails stays registered and disabled, with its real state in the list.
import { computed, onMounted, reactive, ref } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { isOwner, isRealOwner, me, post } from "../manage"
import Modal from "./Modal.vue"

const props = defineProps({ candidates: { type: Array, default: () => [] }, preset: { type: String, default: "" } })
const emit = defineEmits(["close", "manage"])
const OWNER_ONLY = ["ops.read", "ops.write"]
const FRESH_SECONDS = 120

const s = reactive({ owner_admin_id: props.preset, name: "", token: "", filter: "", botId: "", username: "", vpn: "direct", features: [], allFeatures: [], profiles: [],
  passed: new Set(), error: "", busy: false, state: null })
const current = ref("isp")
const ALL = ["isp", "token", "verify", "vpn", "check", "options", "enable"]
const steps = computed(() => ALL.filter((id) => (id !== "vpn" || s.profiles.length) && (id !== "check" || s.vpn !== "direct")))
const shown = computed(() => props.candidates.filter((item) => item.label.toLowerCase().includes(s.filter.trim().toLowerCase())))
const featureKey = (name) => "tg_f_" + name.replaceAll(".", "_")
const allowed = (name) => (OWNER_ONLY.includes(name) ? isOwner() && s.owner_admin_id === me.value?.id : isOwner() || !!me.value?.permissions?.includes(name))

onMounted(async () => {
  try { s.allFeatures = (await api("/api/telegram/features")).items || [] } catch { s.allFeatures = [] }
  if (isOwner()) { try { s.profiles = (await api("/api/telegram/egress/profiles")).items || [] } catch { s.profiles = [] } }
})

function pass(id) { s.passed.add(id); s.error = ""; const next = steps.value[steps.value.indexOf(id) + 1]; if (next) enter(next) }
async function run(work) {
  if (s.busy) return
  s.busy = true
  s.error = ""
  try { await work() } catch (exc) { s.error = errorText(exc.message) } finally { s.busy = false }
}
function enter(id) {
  current.value = id
  if (id === "verify") setTimeout(verify, 0)                              // after the step that led here has released the busy flag
}

const stepIsp = () => { if (s.owner_admin_id) pass("isp") }
const stepToken = () => run(async () => {
  const value = s.token
  s.token = ""                                                             // never kept on screen once sent
  if (!s.botId) {
    const made = await post("/api/telegram/bots", { owner_admin_id: s.owner_admin_id, name: s.name })
    try { await post(`/api/telegram/bots/${made.id}/token`, { token: value }) }
    catch (exc) { await api(`/api/telegram/bots/${made.id}`, { method: "DELETE" }).catch(() => {}); throw exc }        // a refused token leaves no half-made bot
    s.botId = made.id
  } else {
    await post(`/api/telegram/bots/${s.botId}/token`, { token: value })    // a new token for the bot this wizard registered
  }
  pass("token")
})
const verify = () => run(async () => {
  const out = await post(`/api/telegram/bots/${s.botId}/verify`, {})
  s.username = out.username || ""
  const detail = await api(`/api/telegram/bots/${s.botId}`)
  s.features = [...(detail.features || [])]
  pass("verify")
})
const stepVpn = () => run(async () => {
  await post(`/api/telegram/bots/${s.botId}/connectivity`, s.vpn === "direct" ? { mode: "shared", profile_id: null, fail_closed: false } : { mode: "emergency", profile_id: s.vpn, fail_closed: false })
  pass("vpn")
})
const stepCheck = () => run(async () => { await post(`/api/telegram/bots/${s.botId}/connectivity/test`, {}); pass("check") })
// this panel's own address for the links the bot sends; only the real Owner may set it
const stepOptions = () => run(async () => { await post(`/api/telegram/bots/${s.botId}`, { features: s.features, ...(isRealOwner() && location.protocol === "https:" ? { public_origin: location.origin } : {}) }); pass("options") })

const fresh = (bot) => !!bot?.last_poll_at && (Date.now() - new Date(bot.last_poll_at).getTime()) / 1000 < FRESH_SECONDS
const stepEnable = () => run(async () => {
  if (!s.state?.enabled) await post(`/api/telegram/bots/${s.botId}`, { enabled: true })
  else await post(`/api/telegram/bots/${s.botId}/retry`, {})
  for (let i = 0; i < 10; i += 1) {                                        // the worker's own first poll is the proof that the bot is running (about 20 seconds at most)
    s.state = await api(`/api/telegram/bots/${s.botId}`)
    if (fresh(s.state) && !s.state.last_error) { s.passed.add("enable"); return }
    await new Promise((resolve) => setTimeout(resolve, 2000))
  }
  throw new Error(s.state?.last_error || "telegram_worker_not_polling")
})
const done = computed(() => s.passed.has("enable"))
</script>

<template>
  <Modal :title="t('tg_register')" wide @close="emit('close')">
    <div class="stack" data-testid="telegram-add-form">
      <ol class="tgw-steps" :aria-label="t('tg_register')">
        <li v-for="(id, i) in steps" :key="id" :class="{ on: id === current, ok: s.passed.has(id) }" :data-step="id">{{ i + 1 }}. {{ t('tgw_' + id) }}</li>
      </ol>
      <p v-if="s.error" class="error" role="alert" data-testid="telegram-add-error">{{ s.error }}</p>

      <form v-if="current === 'isp'" class="stack" autocomplete="off" @submit.prevent="stepIsp">
        <label>{{ t('tg_pickIsp') }}
          <input v-if="candidates.length > 8" v-model="s.filter" type="search" :placeholder="t('tg_search')" :aria-label="t('tg_search')" data-field="add-filter" />
          <select v-model="s.owner_admin_id" required data-field="add-isp">
            <option value="" disabled>{{ t('tg_pickIsp') }}</option>
            <option v-for="item in shown" :key="item.id" :value="item.id">{{ item.label }}</option>
          </select></label>
        <p v-if="!candidates.length" class="hint">{{ t('tg_noIsps') }}</p>
        <label>{{ t('tg_botName') }}<input v-model="s.name" maxlength="64" data-field="add-name" :placeholder="t('tg_botNameHint')" :aria-label="t('tg_botName')" /></label>
        <div class="dialog-actions"><button class="primary" type="submit" :disabled="!s.owner_admin_id" data-action="add-bot-go">{{ t('tgw_next') }}</button></div>
      </form>

      <form v-else-if="current === 'token'" class="stack" autocomplete="off" @submit.prevent="stepToken">
        <label>{{ t('tg_tokenField') }}<input v-model="s.token" type="password" required minlength="20" maxlength="128" dir="ltr" autocomplete="off" spellcheck="false" placeholder="123456789:AA…" data-field="add-token" /></label>
        <p class="hint">{{ t('tg_addTokenNote') }}</p>
        <div class="dialog-actions">
          <button class="primary" type="submit" :disabled="s.busy || !s.token" data-action="add-bot-go">{{ s.busy ? t('tg_addWorking') : t('tgw_next') }}</button>
          <button v-if="!s.botId" class="quiet" type="button" :disabled="s.busy" @click="current = 'isp'">{{ t('tgw_back') }}</button>
        </div>
      </form>

      <div v-else-if="current === 'verify'" class="stack">
        <p class="hint" role="status">{{ s.busy ? t('tg_addStep_verify') : t('tgw_verifyLead') }}</p>
        <div class="dialog-actions">
          <button class="primary" type="button" :disabled="s.busy" data-action="wizard-retry" @click="verify">{{ t('tgw_retry') }}</button>
          <button class="quiet" type="button" :disabled="s.busy" @click="current = 'token'">{{ t('tgw_newToken') }}</button>
        </div>
      </div>

      <form v-else-if="current === 'vpn'" class="stack" @submit.prevent="stepVpn">
        <p v-if="s.username" class="ok" role="status">@<bdi>{{ s.username }}</bdi> · {{ t('tg_verifiedOk') }}</p>
        <p class="hint">{{ t('tgw_vpnLead') }}</p>
        <label class="check"><input v-model="s.vpn" type="radio" value="direct" />{{ t('tgw_vpnDirect') }}</label>
        <label v-for="item in s.profiles" :key="item.id" class="check"><input v-model="s.vpn" type="radio" :value="item.id" />{{ item.name }} <span class="hint">({{ item.method }})</span></label>
        <div class="dialog-actions"><button class="primary" type="submit" :disabled="s.busy" data-action="add-bot-go">{{ t('tgw_next') }}</button></div>
      </form>

      <div v-else-if="current === 'check'" class="stack">
        <p class="hint">{{ t('tgw_checkLead') }}</p>
        <div class="dialog-actions">
          <button class="primary" type="button" :disabled="s.busy" data-action="add-bot-go" @click="stepCheck">{{ s.busy ? t('tg_addWorking') : t('tgw_check') }}</button>
          <button class="quiet" type="button" :disabled="s.busy" @click="current = 'vpn'">{{ t('tgw_back') }}</button>
        </div>
      </div>

      <form v-else-if="current === 'options'" class="stack" @submit.prevent="stepOptions">
        <p v-if="s.username && !s.profiles.length" class="ok" role="status">@<bdi>{{ s.username }}</bdi> · {{ t('tg_verifiedOk') }}</p>
        <p class="hint">{{ t('tg_featuresLead') }}</p>
        <div class="tgw-features">
          <label v-for="name in s.allFeatures" :key="name" class="check"><input v-model="s.features" type="checkbox" :value="name" :disabled="!allowed(name)" />{{ t(featureKey(name)) }}</label>
        </div>
        <div class="dialog-actions"><button class="primary" type="submit" :disabled="s.busy" data-action="add-bot-go">{{ t('tgw_next') }}</button></div>
      </form>

      <div v-else-if="current === 'enable'" class="stack" data-testid="telegram-add-result">
        <p v-if="done" class="ok" role="status">{{ t('tgw_running') }}</p>
        <p v-else class="hint">{{ t('tgw_enableLead') }}</p>
        <table v-if="s.state" class="view"><tbody>
          <tr><th>@</th><td><bdi>{{ s.username || '—' }}</bdi></td></tr>
          <tr><th>{{ t('tg_enabled') }}</th><td>{{ s.state.enabled ? t('tg_yes') : t('tg_no') }}</td></tr>
          <tr><th>{{ t('tgw_lastPoll') }}</th><td><bdi>{{ s.state.last_poll_at || '—' }}</bdi></td></tr>
          <tr v-if="s.state.last_error"><th>{{ t('tg_lastError') }}</th><td class="error">{{ errorText(s.state.last_error) }}</td></tr>
        </tbody></table>
        <div class="dialog-actions">
          <button v-if="!done" class="primary" type="button" :disabled="s.busy" data-action="add-bot-go" @click="stepEnable">{{ s.busy ? t('tg_addWorking') : s.state ? t('tgw_retry') : t('tgw_enable') }}</button>
          <button class="quiet" type="button" data-action="add-bot-manage" @click="emit('manage', s.botId)">{{ t('tg_manage') }}</button>
          <button v-if="done" class="quiet" type="button" @click="emit('close')">{{ t('tg_close') }}</button>
        </div>
      </div>
    </div>
  </Modal>
</template>

<style>
.tgw-steps { display: flex; flex-wrap: wrap; gap: 6px; margin: 0; padding: 0; list-style: none; font-size: 12.5px; }
.tgw-steps li { padding: 3px 10px; border-radius: 999px; border: 1px solid var(--line); opacity: .7; }
.tgw-steps li.on { opacity: 1; border-color: var(--accent, currentColor); font-weight: 700; }
.tgw-steps li.ok { opacity: 1; }
.tgw-steps li.ok::after { content: " ✓"; }
.tgw-features { display: grid; grid-template-columns: repeat(auto-fill, minmax(200px, 1fr)); gap: 4px 12px; }
</style>
