<script setup>
// Renew one customer or every selected customer for a number of days, counted from now. One dialog for both (it replaces a browser prompt for one customer and fills a gap: the backend has
// always had a bulk renew, POST /api/customers/bulk with action "renew", but the list had no way to ask for it). The server decides what a renewal costs and who may renew; whatever
// it refuses is shown here in words and nothing is assumed renewed.
import { computed, ref } from "vue"
import { api, forgetKey, keyFor } from "../api"
import { errorText, t } from "../i18n"
import { can } from "../manage"
import Modal from "./Modal.vue"

// `customers`: the list rows being renewed ({ id, username, expires_at }). A renewal restarts the renewal clock; the customer's effective expiry is the EARLIEST of the fixed date, the
// relative validity and the renewal, so a customer who has a fixed expiry date is not extended by a renewal alone. The dialog says so and offers to move the fixed date too.
const props = defineProps({ customers: { type: Array, required: true } })
const emit = defineEmits(["close", "done"])
const days = ref(30)
const busy = ref(false)
const error = ref("")
const ids = computed(() => props.customers.map((c) => c.id))
const names = computed(() => props.customers.map((c) => c.username))
const fixed = computed(() => props.customers.filter((c) => c.expires_at))
const canMoveFixed = computed(() => can("customers.expiry"))
const moveFixed = ref(true)
const many = computed(() => ids.value.length > 1)
const valid = computed(() => Number.isInteger(Number(days.value)) && Number(days.value) >= 1 && Number(days.value) <= 3650)
const shownNames = computed(() => names.value.slice(0, 6).join(", ") + (names.value.length > 6 ? " …" : ""))

async function submit() {
  if (busy.value || !valid.value) return
  busy.value = true
  error.value = ""
  const seconds = Number(days.value) * 86400
  const until = new Date(Date.now() + seconds * 1000).toISOString()
  const alsoDate = moveFixed.value && canMoveFixed.value && fixed.value.length > 0
  try {
    let updated = 1
    if (many.value) {
      const body = { ids: ids.value, action: "renew", renew_seconds: seconds, confirm: true }
      const out = await api("/api/customers/bulk", { method: "POST", headers: { "Idempotency-Key": keyFor("bulk:renew", body) }, body: JSON.stringify(body) })
      forgetKey("bulk:renew", body)
      updated = out.updated ?? ids.value.length
      if (alsoDate) await api("/api/customers/bulk/edit", { method: "POST", body: JSON.stringify({ ids: fixed.value.map((c) => c.id), expires_at: until, confirm: true, preview: false }) })
    } else {
      const body = { renew_seconds: seconds, ...(alsoDate ? { expires_at: until } : {}) }
      await api("/api/customers/" + ids.value[0], { method: "POST", headers: { "Idempotency-Key": keyFor("renew:" + ids.value[0], body) }, body: JSON.stringify(body) })
      forgetKey("renew:" + ids.value[0], body)
    }
    emit("done", { updated, days: Number(days.value), movedDates: alsoDate ? fixed.value.length : 0 })
  } catch (exc) { error.value = errorText(exc.message) } finally { busy.value = false }
}
</script>

<template>
  <Modal :title="many ? t('rn_title') : t('rn_titleOne').replace('{name}', names[0] || '')" @close="emit('close')">
    <form class="stack" data-testid="renew-form" @submit.prevent="submit">
      <p v-if="error" class="error" role="alert" data-testid="renew-error">{{ error }}</p>
      <label>{{ t('rn_days') }}<input v-model.number="days" type="number" min="1" max="3650" step="1" required inputmode="numeric" dir="ltr" data-field="renew-days" /></label>
      <div class="row">
        <button v-for="preset in [30, 60, 90, 180, 365]" :key="preset" type="button" class="quiet" :data-preset="preset" @click="days = preset">{{ preset }}</button>
      </div>
      <p class="hint" data-testid="renew-summary">{{ (many ? t('rn_summary') : t('rn_summaryOne')).replace('{n}', ids.length).replace('{days}', days) }}</p>
      <p v-if="many && names.length" class="hint" dir="auto"><bdi>{{ shownNames }}</bdi></p>
      <div v-if="fixed.length" class="notice" role="note" data-testid="renew-fixed"><div>
        {{ t('rn_fixedNotice').replace('{n}', fixed.length) }}
        <label class="check"><input v-model="moveFixed" type="checkbox" :disabled="!canMoveFixed" data-field="renew-move-fixed" />{{ canMoveFixed ? t('rn_moveFixed').replace('{days}', days) : t('rn_noMoveRight') }}</label>
      </div></div>
      <p class="hint">{{ t('rn_note') }}</p>
      <div class="dialog-actions">
        <button class="primary" type="submit" :disabled="busy || !valid" data-action="renew-confirm">{{ busy ? t('loading') : t('rn_confirm') }}</button>
        <button class="quiet" type="button" :disabled="busy" data-action="renew-cancel" @click="emit('close')">{{ t('cancel') }}</button>
      </div>
    </form>
  </Modal>
</template>
