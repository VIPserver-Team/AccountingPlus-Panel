<script setup>
// The compact popup behind a service-family label in Customer Search (Classic VPN, Proxy, WireGuard). It only READS what already exists and never creates or changes anything.
//  - Classic VPN: the customer's username and password and nothing else (no server address, host name, port or routing). The password is shown only to an administrator who holds
//    `customers.password.reveal`, only when the server can read it back, and only in memory while the popup is open.
//  - Proxy and WireGuard: the existing subscription link, configurations, QR and copy / download actions, exactly as the server returns them (`ServiceDialog`).
import { t } from "../i18n"
import { notify } from "../notify"
import Modal from "./Modal.vue"
import ServiceDialog from "./ServiceDialog.vue"

const props = defineProps({
  customer: { type: Object, required: true },            // { id, username }
  family: { type: String, required: true },              // classic_vpn | proxy | wireguard
  canReveal: Boolean,
  passwordEntry: { type: Object, default: undefined },  // shares the search page’s state and expiry
})
const emit = defineEmits(["close"])

const WORD = { classic_vpn: "svc_classic", proxy: "svc_proxy", wireguard: "svc_wireguard" }
async function copy(text, done) {
  try { await navigator.clipboard.writeText(text) } catch {
    const box = document.createElement("textarea")
    box.value = text
    document.body.appendChild(box)
    box.select()
    document.execCommand("copy")
    box.remove()
  }
  notify(done)
}

</script>

<template>
  <Modal v-if="family === 'classic_vpn'" :title="customer.username + ' · ' + t(WORD.classic_vpn)" @close="emit('close')">
    <div class="fam-box" data-dialog="family-classic" data-testid="family-dialog">
      <p class="hint">{{ t('fam_classicNote') }}</p>
      <dl class="facts">
        <dt>{{ t('username') }}</dt>
        <dd><b class="tech" dir="ltr" data-field="fam-username">{{ customer.username }}</b>
          <button type="button" class="quiet" data-action="fam-copy-username" @click="copy(customer.username, t('fam_userCopied'))">{{ t('svcd_copy') }}</button></dd>
        <dt>{{ t('password') }}</dt>
        <dd>
          <template v-if="passwordEntry?.state === 'available'">
            <b class="tech" dir="ltr" data-field="fam-password">{{ passwordEntry.value }}</b>
            <button type="button" class="quiet" data-action="fam-copy-password" @click="copy(passwordEntry.value, t('adv_pwCopied'))">{{ t('svcd_copy') }}</button>
          </template>
          <span v-else-if="passwordEntry?.state === 'unavailable'" class="muted" data-field="fam-password" :title="t('adv_pwUnavailableHint')">{{ t('adv_pwUnavailable') }}</span>
          <span v-else-if="passwordEntry?.state === 'restricted'" class="muted" data-field="fam-password" :title="t('adv_pwRestrictedHint')">{{ t('adv_pwRestricted') }}</span>
          <span v-else class="muted" data-field="fam-password">•••••• {{ t(canReveal ? 'adv_pwHiddenHint' : 'adv_pwMaskedHint') }}</span>
        </dd>
      </dl>
    </div>
  </Modal>
  <ServiceDialog v-else :customer="customer" :service="family" compact @close="emit('close')" />
</template>

<style scoped>
.fam-box { display: grid; gap: 10px; min-width: min(100%, 320px); }
.facts { display: grid; grid-template-columns: max-content 1fr; gap: 6px 12px; margin: 0; }
.facts dt { color: var(--ink-3, #8b93a1); }
.facts dd { margin: 0; overflow-wrap: anywhere; display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
</style>
