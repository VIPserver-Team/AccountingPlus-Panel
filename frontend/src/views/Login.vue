<script setup>
import { onMounted, ref } from "vue"
import { useRouter } from "vue-router"
import { api } from "../api"
import BrandLogo from "../components/BrandLogo.vue"
import CreatorCredit from "../components/CreatorCredit.vue"
import Icon from "../components/Icon.vue"
import { errorText, t, useI18n } from "../i18n"

const { toggle } = useI18n()
const router = useRouter()
const username = ref("")
const password = ref("")
const error = ref("")
const busy = ref(false)
const reveal = ref(false)
const note = ref("")

// after My account changed the Admin's sign-in details: say what changed and start with the new username filled in (never a password)
onMounted(() => {
  let done = null
  try { done = JSON.parse(sessionStorage.getItem("ng-credentials-changed") || "null"); sessionStorage.removeItem("ng-credentials-changed") } catch { done = null }
  if (!done?.username) return
  username.value = done.username
  note.value = t(done.renamed && done.rekeyed ? "acct_doneBoth" : done.renamed ? "acct_doneUser" : "acct_donePass").replace("{name}", "\u2066" + done.username + "\u2069")
  setTimeout(() => document.getElementById("login-pass")?.focus(), 0)
})

async function submit() {
  error.value = ""
  busy.value = true
  try {
    const body = await api("/api/login", { method: "POST", body: JSON.stringify({ username: username.value, password: password.value }) })
    localStorage.setItem("ng-token", body.token)
    router.push("/")
  } catch (exc) {
    error.value = errorText(exc.message)
  } finally { busy.value = false }
}
</script>

<template>
  <div class="login">
    <form @submit.prevent="submit">
      <BrandLogo size="lg" class="login-brand" />
      <p class="muted" style="margin: 0">{{ t('signIn') }}</p>
      <label class="field"><span>{{ t('username') }}</span><input id="login-user" v-model="username" class="tech" autocomplete="username" required autofocus /></label>
      <label class="field"><span>{{ t('password') }}</span>
        <span class="pw"><input id="login-pass" v-model="password" class="tech" :type="reveal ? 'text' : 'password'" autocomplete="current-password" required />
          <button class="quiet icon pw-toggle" type="button" :aria-pressed="reveal" :aria-label="reveal ? t('hidePassword') : t('showPassword')" :title="reveal ? t('hidePassword') : t('showPassword')" @click="reveal = !reveal"><Icon name="eye" :size="16" /></button></span></label>
      <p v-if="note" class="ok" role="status"><Icon name="check" :size="15" />{{ note }}</p>
      <p v-if="error" class="error" role="alert"><Icon name="alert" :size="15" />{{ error }}</p>
      <button class="primary login-go" type="submit" :disabled="busy">{{ t('enter') }}</button>
      <button class="quiet" type="button" @click="toggle">{{ t('language') }}</button>
    </form>
    <CreatorCredit class="login-credit" />
  </div>
</template>
