<script setup>
// Add or edit ONE emergency VPN profile: WireGuard (manual fields), WireGuard from a pasted configuration, or WireGuard from an AccountingPlus peer (L2TP was cancelled as a Telegram transport).
// Every save is a real call to /api/telegram/egress/profiles/...; the result shown is the backend's. Secrets are write-only: a blank secret keeps the stored one on an
// edit, and the pasted configuration / private key are cleared from this page the moment they are sent.
import { computed, ref } from "vue"
import { RouterLink } from "vue-router"
import { errorText, t } from "../i18n"
import { post } from "../manage"
import { advancedInUse, blankImport, blankManaged, blankWireguard, formFromItem, importBody, looksLikeWireguardConfig, managedBody, peerTargets, wireguardBody } from "../telegramEgress"
import Modal from "./Modal.vue"

const props = defineProps({
  kind: { type: String, required: true },                      // wireguard | import | managed
  item: { type: Object, default: null },                       // the catalog item being edited (null: a new profile)
  peers: { type: Array, default: () => [] },                   // eligible AccountingPlus WireGuard peers (managed)
  groups: { type: Array, default: () => [] },
  servers: { type: Array, default: () => [] },
})
const emit = defineEmits(["close", "saved"])

const editing = computed(() => !!props.item)
const form = ref(props.kind === "wireguard" ? (props.item ? formFromItem(props.item) : blankWireguard()) : props.kind === "import" ? { ...blankImport(), name: props.item?.name || "" } : blankManaged())
const busy = ref(false)
const error = ref("")
const advancedOpen = ref(props.kind === "wireguard" && !!props.item && advancedInUse(form.value))        // opens by itself only when a stored profile uses non-default values
const stored = computed(() => props.item?.profile || {})

const title = computed(() => props.kind === "import" ? t(editing.value ? "em_form_replace" : "em_form_import") : props.kind === "managed" ? t("em_form_managed")
  : t((editing.value ? "em_form_edit_" : "em_form_add_") + props.kind))
const peer = computed(() => props.peers.find((row) => row.id === form.value.peer_id) || null)
const targets = computed(() => (peer.value ? peerTargets(peer.value, props.groups.find((g) => g.id === peer.value.group_id)) : []))
const serverName = (id) => props.servers.find((row) => row.id === id)?.name || id.slice(0, 8)
const importInvalid = computed(() => props.kind === "import" && form.value.configuration !== "" && !looksLikeWireguardConfig(form.value.configuration))

async function save() {
  if (busy.value) return
  if (props.kind === "import" && !looksLikeWireguardConfig(form.value.configuration)) { error.value = t("em_importInvalid"); return }
  busy.value = true
  error.value = ""
  const id = props.item?.id
  try {
    let out
    if (props.kind === "wireguard") out = await post("/api/telegram/egress/profiles/wireguard", wireguardBody(form.value, id))
    else if (props.kind === "import") out = await post("/api/telegram/egress/profiles/wireguard/import", importBody(form.value, id))
    else out = await post("/api/telegram/egress/profiles/wireguard/managed", managedBody(form.value, id))
    form.value = props.kind === "import" ? blankImport() : form.value
    for (const secret of ["private_key", "preshared_key", "configuration"]) if (secret in form.value) form.value[secret] = ""
    emit("saved", out)
  } catch (exc) { error.value = errorText(exc.message) } finally { busy.value = false }
}
</script>

<template>
  <Modal :title="title" wide @close="emit('close')">
    <form class="stack" data-testid="egress-profile-form" :data-kind="kind" @submit.prevent="save">
      <p v-if="error" class="error" role="alert" data-testid="egress-form-error">{{ error }}</p>
      <label>{{ t('em_name') }}<input v-model="form.name" required maxlength="64" autocomplete="off" data-field="name" /></label>

      <template v-if="kind === 'wireguard'">
        <p class="hint">{{ t('em_wgManualLead') }}</p>
        <div class="grid2">
          <label>{{ t('tgv_endpoint') }}<input v-model="form.endpoint_host" required dir="ltr" autocomplete="off" data-field="endpoint_host" /></label>
          <label>{{ t('tgv_port') }}<input v-model="form.endpoint_port" type="number" min="1" max="65535" required dir="ltr" /></label>
          <label>{{ t('tgv_privateKey') }}<input v-model="form.private_key" type="password" dir="ltr" autocomplete="new-password" :required="!editing" :placeholder="editing && stored.has_private_key ? t('em_keepStored') : ''" data-field="private_key" /></label>
          <label>{{ t('tgv_serverKey') }}<input v-model="form.server_public_key" required dir="ltr" autocomplete="off" data-field="server_public_key" /></label>
          <label>{{ t('tgv_tunnelAddress') }}<input v-model="form.tunnel_address" required dir="ltr" placeholder="10.66.0.2/32" /></label>
          <label>{{ t('tgv_dns') }}<input v-model="form.dns" required dir="ltr" placeholder="10.66.0.1" /></label>
        </div>
        <details class="advanced" data-testid="egress-advanced" :open="advancedOpen" @toggle="advancedOpen = $event.target.open">
          <summary>{{ t('em_advanced') }}</summary>
          <p class="hint">{{ t('em_advancedLead') }}</p>
          <div class="grid2">
            <label>{{ t('tgv_psk') }}<input v-model="form.preshared_key" type="password" dir="ltr" autocomplete="new-password" :placeholder="editing && stored.has_preshared_key ? t('em_keepStored') : t('tgv_optional')" /></label>
            <label v-if="editing && stored.has_preshared_key" class="check"><input v-model="form.clear_preshared_key" type="checkbox" />{{ t('tgv_clearPsk') }}</label>
            <label>{{ t('tgv_allowed') }}<input v-model="form.allowed_ips" required dir="ltr" /></label>
            <label>MTU<input v-model="form.mtu" type="number" min="1200" max="1500" dir="ltr" /></label>
            <label>{{ t('tgv_keepalive') }}<input v-model="form.persistent_keepalive" type="number" min="0" max="600" dir="ltr" /></label>
          </div>
        </details>
      </template>

      <template v-else-if="kind === 'import'">
        <label>{{ t('em_importLabel') }}
          <textarea v-model="form.configuration" rows="10" dir="ltr" spellcheck="false" autocomplete="off" required class="mono" data-field="configuration" placeholder="[Interface]&#10;PrivateKey = …&#10;Address = …&#10;&#10;[Peer]&#10;PublicKey = …&#10;AllowedIPs = …&#10;Endpoint = host:port" />
        </label>
        <p class="hint">{{ t('em_importHint') }}</p>
        <p v-if="importInvalid" class="error" role="alert">{{ t('em_importInvalid') }}</p>
      </template>

      <template v-else>
        <p v-if="!peers.length" class="notice" data-testid="egress-managed-none">{{ t('em_managedNone') }} <RouterLink to="/wireguard" @click="emit('close')">{{ t('em_openWireguard') }}</RouterLink></p>
        <template v-else>
          <label>{{ t('em_managedPeer') }}
            <select v-model="form.peer_id" required data-field="peer_id" @change="form.target_id = ''">
              <option value="" disabled>{{ t('em_managedPick') }}</option>
              <option v-for="row in peers" :key="row.id" :value="row.id">{{ row.username || row.name }} · {{ row.group_name }} · {{ row.tunnel_address }}</option>
            </select>
          </label>
          <label v-if="targets.length > 1">{{ t('em_managedTarget') }}
            <select v-model="form.target_id" data-field="target_id">
              <option value="">{{ t('em_managedDefault') }}</option>
              <option v-for="id in targets" :key="id" :value="id">{{ serverName(id) }}</option>
            </select>
          </label>
          <p class="hint">{{ t('em_managedNote') }}</p>
        </template>
      </template>

      <p v-if="kind !== 'managed'" class="hint">{{ t('tgv_secretNote') }}</p>
      <div class="dialog-actions">
        <button class="primary" type="submit" :disabled="busy || (kind === 'managed' && !peers.length)" data-action="egress-save">{{ t('em_save') }}</button>
        <button class="quiet" type="button" :disabled="busy" @click="emit('close')">{{ t('em_cancel') }}</button>
      </div>
    </form>
  </Modal>
</template>
