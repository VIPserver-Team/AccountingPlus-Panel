<script setup>
// Android App Builder: this installation's own app (name, package, logo, domains), built and signed by the server's isolated builder.
import { onMounted, onUnmounted, ref } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"

const state = ref(null)
const form = ref({})
const error = ref("")
const busy = ref(false)
let timer = null

async function load() {
  try {
    state.value = await api("/api/app-builder")
    form.value = { ...state.value.config }
    error.value = ""
  } catch (e) { error.value = errorText(e.message) }
}
async function act(run) {
  busy.value = true
  error.value = ""
  try { await run(); await load() } catch (e) { error.value = errorText(e.message) } finally { busy.value = false }
}
const save = () => act(() => api("/api/app-builder", { method: "PUT", body: JSON.stringify({
  app_name: form.value.app_name, package: form.value.package, version_name: form.value.version_name, version_code: Number(form.value.version_code),
  primary: form.value.primary, reserved: form.value.reserved }) }))
const build = () => act(async () => { await save(); await api("/api/app-builder/builds", { method: "POST" }) })
async function upload(event) {
  const file = event.target.files[0]
  if (!file) return
  await act(async () => {
    const token = localStorage.getItem("ng-token")
    const answer = await fetch("/api/app-builder/logo", { method: "PUT", headers: { authorization: `Bearer ${token}`, "content-type": "image/png" }, body: file })
    if (!answer.ok) throw new Error((await answer.json().catch(() => ({}))).detail || "request_failed")
  })
}
async function download(build, kind) {
  const token = localStorage.getItem("ng-token")
  const answer = await fetch(`/api/app-builder/builds/${build.id}/${kind}`, { headers: { authorization: `Bearer ${token}` } })
  if (!answer.ok) { error.value = errorText("build_missing"); return }
  const link = document.createElement("a")
  link.href = URL.createObjectURL(await answer.blob())
  link.download = kind === "apk" ? `${build.package}-${build.version_name}.apk` : `build-${build.id}.log`
  link.click()
  URL.revokeObjectURL(link.href)
}
onMounted(() => { load(); timer = setInterval(() => { if (state.value?.builds?.some(b => ["queued", "running"].includes(b.state))) load() }, 15000) })
onUnmounted(() => clearInterval(timer))
</script>

<template>
  <section class="page">
    <h1>{{ t("ab_title") }}</h1>
    <p class="lead">{{ t("ab_lead") }}</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <template v-if="state">
      <p v-if="!state.tools" class="notice warn">{{ t("ab_notInstalled") }}</p>
      <div class="card">
        <label>{{ t("ab_appName") }}<input v-model="form.app_name" maxlength="30"></label>
        <label>{{ t("ab_package") }}<input v-model="form.package" dir="ltr" maxlength="128" placeholder="com.example.vpn"><small>{{ t("ab_packageHint") }}</small></label>
        <label>{{ t("ab_versionName") }}<input v-model="form.version_name" dir="ltr" maxlength="24"></label>
        <label>{{ t("ab_versionCode") }}<input v-model="form.version_code" type="number" min="1" dir="ltr"><small>{{ t("ab_versionHint") }}</small></label>
        <label>{{ t("ab_primary") }}<input v-model="form.primary" dir="ltr" maxlength="253" placeholder="panel.example.com"></label>
        <label>{{ t("ab_reserved") }}<input v-model="form.reserved" dir="ltr" maxlength="253" placeholder="spare.example.com"></label>
        <p class="muted" dir="ltr">{{ t("ab_serverDomains") }}: {{ state.domains.primary || "—" }} / {{ state.domains.backup || "—" }} / {{ state.domains.reserved || "—" }}</p>
        <label>{{ t("ab_logo") }}<input type="file" accept="image/png" @change="upload"></label>
        <p v-if="state.config.has_logo" class="muted">✓ PNG</p>
        <div class="actions">
          <button type="button" :disabled="busy" @click="save">{{ t("ab_save") }}</button>
          <button type="button" class="primary" :disabled="busy || !state.tools" @click="build">{{ t("ab_build") }}</button>
        </div>
      </div>
      <div v-if="state.tools" class="card">
        <p>{{ t("ab_source") }}: <b dir="ltr">{{ state.tools.kit }}</b></p>
        <p>{{ t("ab_signer") }}: <code dir="ltr">{{ state.tools.signer_sha256 }}</code></p>
        <p class="notice warn">{{ t("ab_keyWarning") }}</p>
      </div>
      <h2>{{ t("ab_builds") }}</h2>
      <div v-if="state.builds.length" class="table-wrap"><table class="table">
        <tbody>
          <tr v-for="b in state.builds" :key="b.id">
            <td dir="ltr">{{ (b.created_at || "").replace("T", " ").slice(0, 16) }}</td>
            <td dir="ltr">{{ b.app_name }} · {{ b.package }} · {{ b.version_name }} ({{ b.version_code }})</td>
            <td>{{ t("ab_state_" + b.state) }}<span v-if="b.error" class="error"> · {{ b.error }}</span></td>
            <td>
              <button v-if="b.state === 'done'" type="button" class="quiet" @click="download(b, 'apk')">{{ t("ab_download") }}</button>
              <button v-if="b.state === 'done' || b.state === 'failed'" type="button" class="quiet" @click="download(b, 'log')">{{ t("ab_log") }}</button>
            </td>
          </tr>
        </tbody>
      </table></div>
    </template>
  </section>
</template>
