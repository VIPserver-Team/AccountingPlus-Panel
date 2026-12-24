<script setup>
// "Type your own password again" before a file with real passwords is made. The password goes to `/api/me/confirm-password` only; this component never keeps it.
import { ref } from "vue"
import { errorText, t } from "../i18n"
import { confirmPassword } from "../credentialExport"
import Modal from "./Modal.vue"

const props = defineProps({ body: { type: String, default: "" } })          // another explanation than the credential-file one (e.g. a destructive bulk action)
const emit = defineEmits(["done", "cancel"])
const password = ref("")
const busy = ref(false)
const problem = ref("")

async function submit() {
  if (!password.value || busy.value) return
  busy.value = true
  problem.value = ""
  try {
    await confirmPassword(password.value)
    password.value = ""
    emit("done")
  } catch (exc) {
    problem.value = errorText(exc.message)
    password.value = ""
  } finally { busy.value = false }
}
</script>

<template>
  <Modal :title="t('dx_confirmTitle')" @close="emit('cancel')">
    <form class="stack" data-form="fresh-password" @submit.prevent="submit">
      <p class="notice" role="note">{{ props.body ? t(props.body) : t('dx_confirmBody') }}</p>
      <label class="field"><span>{{ t('password') }}</span>
        <input v-model="password" type="password" autocomplete="current-password" dir="ltr" data-field="fresh-password" required /></label>
      <p v-if="problem" class="error" role="alert" data-field="fresh-error">{{ problem }}</p>
      <div class="row"><button class="primary" type="submit" :disabled="busy || !password" data-action="fresh-confirm">{{ t('dx_confirm') }}</button><button type="button" @click="emit('cancel')">{{ t('cancel') }}</button></div>
    </form>
  </Modal>
</template>
