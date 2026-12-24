<script setup>
// How a Shahan panel is reached, one component for both forms that register it (the Shahan page and Servers → Proxy → Shahan): an API token (the panel's documented apiV1, proved by one
// read-only `serverinfo`) or the administrator's own username and password (compatibility). The form object belongs to the caller; this only edits it. A stored token or password is
// never shown: when editing, a blank field keeps it. The API address is optional: blank means "detect it", and a successful test shows the address that answered.
import { t } from "../i18n"

defineProps({
  form: { type: Object, required: true },          // { auth, username, password, token, api_url }
  editing: { type: Boolean, default: false },
  hasCredential: { type: Boolean, default: false },
  locked: { type: Boolean, default: false },
  detected: { type: String, default: "" },         // the API address the last test reached
})
</script>

<template>
  <div class="sha" data-block="shahan-auth">
    <label>{{ t('sh_method') }}
      <select v-model="form.auth" :disabled="locked" data-field="auth">
        <option value="api_token">{{ t('sh_method_token') }}</option>
        <option value="admin_password">{{ t('sh_method_password') }}</option>
      </select></label>
    <template v-if="form.auth === 'api_token'">
      <label>{{ t('sh_apiUrl') }}
        <input v-model="form.api_url" dir="ltr" autocomplete="off" :disabled="locked" :placeholder="detected || t('sh_apiUrlAuto')" data-field="api-url" /></label>
      <label>{{ t('sh_token') }}
        <input v-model="form.token" type="password" dir="ltr" autocomplete="off" :disabled="locked" :placeholder="editing && hasCredential ? t('em_keepStored') : ''" data-field="token" /></label>
      <p class="hint" data-block="token-note">{{ t('sh_tokenNote') }}</p>
    </template>
    <template v-else>
      <label>{{ t('sh_username') }}
        <input v-model="form.username" dir="ltr" autocomplete="off" :disabled="locked" :placeholder="editing ? t('em_keepStored') : ''" data-field="username" /></label>
      <label>{{ t('sh_password') }}
        <input v-model="form.password" type="password" dir="ltr" autocomplete="new-password" :disabled="locked" :placeholder="editing ? t('em_keepStored') : ''" data-field="password" /></label>
      <p class="hint">{{ t('sh_authNote') }}</p>
    </template>
  </div>
</template>

<style scoped>
.sha { display: grid; gap: 8px; min-width: 0; }
.sha label { display: grid; gap: 3px; min-width: 0; }
.sha :is(input, select) { width: 100%; max-width: 100%; box-sizing: border-box; min-width: 0; }
.sha .hint { margin: 0; }
</style>
