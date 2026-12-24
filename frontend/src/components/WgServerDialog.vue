<script setup>
import { formatDate } from "../format"
// Add or edit one MikroTik: management method (API / API-SSL, or WinBox), address, management port, username, password (and an optional name). Everything else is detected,
// generated or reused. WinBox is offered so the choice is visible, but it is explained as unavailable (there is no verified implementation); it is never faked by sending API
// messages to it. The router's certificate is shown once for one decision; the password is write-only. Nothing on the router is changed here. No SSH fields.
import { computed, reactive, ref, watch } from "vue"
import { post } from "../manage"
import { errorText } from "../i18n"
import { wgProblem, ws } from "../wgSimple"
import Icon from "./Icon.vue"

const props = defineProps({ server: { type: Object, default: null }, groups: { type: Array, default: () => [] } })
const emit = defineEmits(["done", "cancel", "setup"])

const form = reactive({ name: props.server ? props.server.name : "", host: props.server?.host || "", port: props.server?.port || 8729, user: props.server?.user || "", password: "", group_id: "" })
const method = ref("api")              // "api" or "winbox" (winbox is explained as unavailable and cannot be submitted)
const busy = ref(false)
const error = ref("")
const trust = ref(null)               // { certificate, changed }: the certificate waiting for the Owner's one decision
const outcome = ref(null)             // what the router answered after a save: a short sentence, never raw JSON
const changed = ref(false)            // something was saved even though the dialog stays open (an existing router that turned out to run RouterOS 6)
const savedId = ref(props.server?.id || "")     // once a router is saved the dialog edits THAT record: a retry never creates a second entry
const editing = computed(() => !!savedId.value)
watch(method, (value) => {                // the usual port of the chosen method, unless the Owner typed their own
  if (value === "winbox" && Number(form.port) === 8729) form.port = 8291
  if (value === "api" && Number(form.port) === 8291) form.port = 8729
})
// Add & Configure: a new router, or one saved earlier that was never prepared, goes straight on to the WireGuard plan after it connects. A router that is already prepared is only saved.
const chain = computed(() => !props.server || !props.server.prepared_at)
const title = computed(() => (editing.value ? ws("editServer") : ws("addServer")))
const buttonLabel = computed(() => (busy.value ? ws("connecting") : !chain.value ? ws("save") : editing.value ? ws("saveConfigure") : ws("addConfigure")))
const hex = (value) => (value || "").replace(/(.{2})(?=.)/g, "$1:").toUpperCase()
const when = (stamp) => (stamp ? formatDate(stamp) : "")

function body(extra = {}) {
  const out = { host: form.host.trim(), port: Number(form.port), user: form.user.trim(), password: form.password, method: method.value, ...extra }
  if (form.name.trim()) out.name = form.name.trim()
  if (form.group_id) out.group_id = form.group_id
  return out
}
async function submit(extra = {}) {
  busy.value = true
  error.value = ""
  outcome.value = null
  try {
    const path = editing.value ? "/api/wireguard/mikrotiks/" + savedId.value : "/api/wireguard/mikrotiks"
    const answer = await post(path, body(extra))
    if (answer.server_id) savedId.value = answer.server_id
    if (answer.status === "TRUST_ROUTER") { trust.value = { certificate: answer.certificate, changed: !!answer.changed }; return }
    trust.value = null
    if (answer.status === "ERROR") { error.value = wgProblem(answer.error); return }
    form.password = ""
    if (answer.status === "NEEDS_BOOTSTRAP") {                // saved; api-ssl has no certificate: the one-time setup is reviewed and authorized by the Owner next (nothing was sent)
      emit("done", { message: ws("needsBootstrapSaved"), bootstrapFor: answer.server_id, thenPrepare: chain.value })
      return
    }
    if (answer.status === "UNSUPPORTED") { outcome.value = { kind: "warn", text: ws("notRouterOs7", { version: answer.routeros_version }) }; changed.value = !!answer.credential_saved; return }
    let message = ws("connectedOk", { version: answer.routeros_version, identity: answer.identity })
    if (answer.group_assigned === "choose") message = ws("groupChoose")
    else if (answer.group_assigned === "created") message += " " + ws("groupMade", { name: answer.group_name })
    emit("done", { message, prepareFor: chain.value && answer.group_assigned !== "choose" ? answer.server_id : "" })
  } catch (exc) { error.value = wgProblem(exc.message) || errorText(exc.message) } finally { busy.value = false }
}
const trustAndSave = () => submit({ trust: trust.value.certificate.fingerprint })
</script>

<template>
  <Teleport to="body">
    <div class="dialog-backdrop" @mousedown.self="emit('cancel')">
      <form class="dialog" role="dialog" aria-modal="true" data-dialog="wg-server" @submit.prevent="trust ? trustAndSave() : submit()" @keydown.esc="emit('cancel')">
        <h2 class="dialog-title">{{ title }}</h2>
        <div class="dialog-body">
          <template v-if="!trust">
            <div class="field" role="radiogroup" :aria-label="ws('method')" data-field="wg-method">
              <span>{{ ws('method') }}</span>
              <div class="wg-seg">
                <label :class="{ on: method === 'api' }"><input v-model="method" type="radio" value="api" data-field="wg-method-api" />{{ ws('methodApi') }}</label>
                <label :class="{ on: method === 'winbox' }"><input v-model="method" type="radio" value="winbox" data-field="wg-method-winbox" />{{ ws('methodWinbox') }}</label>
              </div>
            </div>
            <p v-if="method === 'winbox'" class="notice" role="note" data-block="wg-winbox"><Icon name="alert" :size="16" />{{ ws('winboxExplain') }}</p>
          </template>
          <template v-if="!trust && method === 'api'">
            <label class="field"><span>{{ ws('address') }}</span>
              <input v-model="form.host" class="tech" dir="ltr" autocomplete="off" required maxlength="253" data-field="wg-host" /></label>
            <div class="wg-two">
              <label class="field"><span>{{ ws('port') }}</span>
                <input v-model.number="form.port" type="number" min="1" max="65535" class="tech" dir="ltr" required data-field="wg-port" /></label>
              <label class="field"><span>{{ ws('user') }}</span>
                <input v-model="form.user" class="tech" dir="ltr" autocomplete="off" required maxlength="32" data-field="wg-user" /></label>
            </div>
            <p class="hint">{{ ws('portHint') }}</p>
            <label class="field"><span>{{ ws('password') }}</span>
              <input v-model="form.password" type="password" dir="ltr" autocomplete="new-password" maxlength="256" :required="!editing" :placeholder="editing ? '••••••••••••' : ''" data-field="wg-password" /></label>
            <p v-if="editing" class="hint">{{ ws('passwordKeep') }}</p>
            <label class="field"><span>{{ ws('nameOptional') }}</span>
              <input v-model="form.name" autocomplete="off" maxlength="64" data-field="wg-name" /></label>
            <label v-if="!editing && groups.length > 1" class="field"><span>{{ ws('group') }}</span>
              <select v-model="form.group_id" data-field="wg-group"><option value="">{{ ws('assignGroup') }}</option><option v-for="g in groups" :key="g.id" :value="g.id">{{ g.name }}</option></select></label>
            <p v-if="chain" class="hint" data-block="wg-configure-hint">{{ ws('configureHint') }}</p>
          </template>
          <div v-else-if="trust" class="av-trust" data-block="wg-trust">
            <b>{{ ws('trustTitle') }}</b>
            <p>{{ trust.changed ? ws('trustChanged') : ws('trustFirst') }}</p>
            <p class="hint">{{ ws('fingerprint') }}: <bdi class="tech" dir="ltr" data-field="wg-fingerprint">{{ hex(trust.certificate.fingerprint) }}</bdi></p>
            <p v-if="trust.certificate.subject" class="hint">{{ ws('issuedTo') }}: <bdi class="tech">{{ trust.certificate.subject }}</bdi>
              <span v-if="trust.certificate.not_after"> · {{ ws('validUntil') }} <bdi>{{ when(trust.certificate.not_after) }}</bdi></span></p>
          </div>
          <p v-if="error" class="error" role="alert" data-block="wg-error"><Icon name="alert" :size="16" />{{ error }}</p>
          <p v-if="outcome" class="notice" data-block="wg-outcome"><Icon name="alert" :size="16" />{{ outcome.text }}</p>
        </div>
        <div class="dialog-actions">
          <button type="button" data-action="cancel" @click="changed ? emit('done', { message: '' }) : emit('cancel')">{{ ws('cancel') }}</button>
          <span class="spacer" />
          <button v-if="trust" type="button" class="primary" :disabled="busy" data-action="wg-trust" @click="trustAndSave">{{ ws('trustButton') }}</button>
          <button v-else type="submit" class="primary" :disabled="busy || method === 'winbox'" data-action="wg-save">{{ buttonLabel }}</button>
        </div>
      </form>
    </div>
  </Teleport>
</template>

<style scoped>
.tech { overflow-wrap: anywhere; word-break: break-all; }
.wg-two { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
.wg-seg { display: inline-flex; border: 1px solid var(--line); border-radius: var(--radius-sm); overflow: hidden; width: fit-content; max-width: 100%; }
.wg-seg label { display: flex; align-items: center; gap: 6px; padding: 6px 12px; cursor: pointer; color: var(--ink-2); }
.wg-seg label.on { background: var(--accent); color: var(--on-accent, #fff); font-weight: 600; }
.wg-seg input { accent-color: currentColor; }
@media (max-width: 520px) { .wg-two { grid-template-columns: 1fr; } }
.av-trust { display: grid; gap: 6px; padding: 10px 12px; background: var(--info-bg); border: 1px solid var(--line); border-radius: var(--radius-sm); }
</style>
