<script setup>
// The one-time certificate setup for a router whose secure API (api-ssl) has NO certificate. MikroTik documents that such a router can only be reached over an anonymous
// encrypted channel, which does not prove who the router is. Nothing is sent over it until the Owner has read what is being accepted and ticks the box: the authorization is explicit,
// for this router only, and never implied by pressing Add & Configure. No SSH and no WinBox are involved; afterwards every connection verifies the pinned certificate.
import { ref } from "vue"
import { post } from "../manage"
import { wgProblem, ws } from "../wgSimple"
import Icon from "./Icon.vue"

const props = defineProps({ server: { type: Object, required: true }, thenPrepare: { type: Boolean, default: false } })
const emit = defineEmits(["done", "cancel"])

const step = ref("ask")                // ask | working | done | failed
const agreed = ref(false)
const message = ref("")
const fingerprint = ref("")
const detail = ref("")                // the router's own one-line reason, the step and the RouterOS version: facts for a failure, never a secret

async function authorize() {
  if (!agreed.value) return
  step.value = "working"
  try {
    const a = await post("/api/wireguard/mikrotiks/" + props.server.id + "/bootstrap", { acknowledge: true })
    if (a.status === "BOOTSTRAPPED") { step.value = "done"; fingerprint.value = a.fingerprint_display || ""; return }
    step.value = "failed"
    detail.value = [a.detail, a.routeros_version && "RouterOS " + a.routeros_version].filter(Boolean).join(" · ")
    const why = wgProblem(a.error)
    message.value = a.status === "ROLLED_BACK" ? ws("bsRolledBack") + " " + why : a.status === "FAILED" ? ws("bsPartial") + " " + why : why
  } catch (exc) { step.value = "failed"; message.value = wgProblem(exc.message) }
}
function again() { step.value = "ask"; agreed.value = false; message.value = ""; detail.value = "" }
</script>

<template>
  <Teleport to="body">
    <div class="dialog-backdrop" @mousedown.self="step !== 'working' && emit('cancel')">
      <div class="dialog wg-wide" role="dialog" aria-modal="true" data-dialog="wg-bootstrap" @keydown.esc="step !== 'working' && emit('cancel')">
        <h2 class="dialog-title">{{ ws('bsTitle') }} — {{ server.name }}</h2>
        <div class="dialog-body">
          <template v-if="step === 'ask'">
            <p>{{ ws('bsWhy') }}</p>
            <div class="wg-risk" data-block="wg-bootstrap-risk">
              <b><Icon name="alert" :size="15" /> {{ ws('bsRiskTitle') }}</b>
              <p>{{ ws('bsRisk') }}</p>
            </div>
            <p><b>{{ ws('bsWhat') }}</b></p>
            <ol class="wg-steps" data-block="wg-bootstrap-steps"><li>{{ ws('bsStep1') }}</li><li>{{ ws('bsStep2') }}</li><li>{{ ws('bsStep3') }}</li></ol>
            <p class="hint">{{ ws('bsNot') }}</p>
            <label class="wg-ack"><input v-model="agreed" type="checkbox" data-field="wg-bootstrap-ack" /> <span>{{ ws('bsAck') }}</span></label>
            <p class="hint">{{ ws('bsAlt') }}</p>
          </template>
          <p v-if="step === 'working'" class="hint" data-block="wg-bootstrap-working"><Icon name="refresh" :size="14" /> {{ ws('bsWorking') }}</p>
          <template v-if="step === 'done'">
            <p class="ok" role="status" data-block="wg-bootstrap-done"><Icon name="check" :size="16" />{{ ws('bsDone') }}</p>
            <p class="hint">{{ ws('bsFingerprint') }}: <bdi class="tech" dir="ltr" data-field="wg-bootstrap-fingerprint">{{ fingerprint }}</bdi></p>
          </template>
          <p v-if="step === 'failed'" class="error" role="alert" data-block="wg-bootstrap-failed"><Icon name="alert" :size="16" />{{ message }}</p>
          <p v-if="step === 'failed' && detail" class="hint"><bdi class="tech" dir="ltr" data-field="wg-bootstrap-detail">{{ detail }}</bdi></p>
        </div>
        <div class="dialog-actions">
          <button v-if="step !== 'done' && step !== 'working'" type="button" data-action="cancel" @click="emit('cancel')">{{ ws('cancel') }}</button>
          <span class="spacer" />
          <button v-if="step === 'ask'" type="button" class="primary" :disabled="!agreed" data-action="wg-bootstrap-authorize" @click="authorize">{{ ws('bsAuthorize') }}</button>
          <button v-if="step === 'failed'" type="button" data-action="wg-bootstrap-again" @click="again">{{ ws('prepareAgain') }}</button>
          <button v-if="step === 'done'" type="button" class="primary" data-action="wg-bootstrap-close" @click="emit('done')">{{ thenPrepare ? ws('continue') : ws('ok') }}</button>
        </div>
      </div>
    </div>
  </Teleport>
</template>

<style scoped>
.wg-wide { width: min(640px, 100%); }
.tech { overflow-wrap: anywhere; word-break: break-all; }
.wg-risk { display: grid; gap: 4px; padding: 10px 12px; background: var(--warn-bg); color: var(--warn); border: 1px solid color-mix(in srgb, var(--warn-dot) 35%, transparent); border-radius: var(--radius-sm); }
.wg-risk p { margin: 0; color: inherit; }
.wg-steps { margin: 0; padding-inline-start: 20px; display: grid; gap: 4px; }
.wg-ack { display: flex; gap: 8px; align-items: flex-start; cursor: pointer; padding: 8px 10px; border: 1px solid var(--line); border-radius: var(--radius-sm); }
.wg-ack input { margin-top: 3px; }
</style>
