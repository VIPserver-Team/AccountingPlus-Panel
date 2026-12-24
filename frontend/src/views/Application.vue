<script setup>
// Application: the one place that manages the Android customer app. Three tabs over the EXISTING customer-app APIs (nothing new on the server):
//   Servers and subdomains  the published L2TP, SSTP and IKEv2 server lists (and the read-only OpenVPN servers)
//   Guides                  the customer application and tutorial registry (its own save: it is read live by every personal link)
//   OpenVPN profile         upload / replace the complete .ovpn, see its status and servers
//   Publish to customers    what customers have now, what is waiting, and the one Publish button
// The old pages /app-servers and /openvpn-profile redirect here. Changes stay in this page's working copy until they are published.
import { computed, onBeforeUnmount, onMounted } from "vue"
import { onBeforeRouteLeave, useRoute, useRouter } from "vue-router"
import { t } from "../i18n"
import { loadMe } from "../manage"
import { useApplication } from "../useApplication"
import AppOpenVpnTab from "../components/AppOpenVpnTab.vue"
import AppPublishTab from "../components/AppPublishTab.vue"
import AppServersTab from "../components/AppServersTab.vue"
import AppGuidesTab from "../components/AppGuidesTab.vue"
import AppUnlockTab from "../components/AppUnlockTab.vue"
import AppAndroidCard from "../components/AppAndroidCard.vue"

const TABS = ["servers", "openvpn", "guides", "unlock", "publish"]
const route = useRoute()
const router = useRouter()
const app = useApplication()
const tab = computed(() => (TABS.includes(route.query.tab) ? route.query.tab : "servers"))
const label = (name) => t({ servers: "app_tabServers", openvpn: "app_tabOpenvpn", guides: "ag_tab", unlock: "un_tab", publish: "app_tabPublish" }[name])
const go = (name) => router.replace({ query: { tab: name } })

// leaving the page (a link, the back button, closing the tab) with unpublished changes asks once
const warn = (event) => { if (app.dirty) { event.preventDefault(); event.returnValue = "" } }
onBeforeRouteLeave(() => (app.dirty ? window.confirm(t("unsavedLeave")) : true))
onMounted(async () => { window.addEventListener("beforeunload", warn); await loadMe(); await app.load() })
onBeforeUnmount(() => window.removeEventListener("beforeunload", warn))
</script>

<template>
  <div data-page="application">
    <p class="muted">{{ t('app_lead') }}</p>
    <p v-if="app.s.error" class="error" role="alert">{{ app.s.error }}</p>
    <p v-if="app.s.loaded && !app.readable" class="muted">{{ t('ov_noAccess') }}</p>
    <template v-else-if="app.s.loaded">
      <AppAndroidCard />
      <div class="tabs" role="tablist" :aria-label="t('app_nav')">
        <button v-for="name in TABS" :key="name" type="button" role="tab" :class="{ on: tab === name }" :aria-selected="tab === name" :data-tab="name" @click="go(name)">
          {{ label(name) }}<span v-if="name === 'publish' && app.changeCount" class="badge warn-badge" data-block="app-change-count">{{ app.changeCount }}</span>
        </button>
      </div>
      <p v-if="app.dirty && tab !== 'publish'" class="notice" role="status" data-block="app-unpublished">
        <span>{{ t('app_changes').replace('{n}', app.changeCount) }}</span>
        <button type="button" class="primary" data-action="app-go-publish" @click="go('publish')">{{ t('app_reviewPublish') }}</button>
      </p>
      <AppServersTab v-if="tab === 'servers'" :app="app" @open-tab="go" />
      <AppOpenVpnTab v-else-if="tab === 'openvpn'" :app="app" @open-tab="go" />
      <AppGuidesTab v-else-if="tab === 'guides'" />
      <AppUnlockTab v-else-if="tab === 'unlock'" />
      <AppPublishTab v-else :app="app" />
    </template>
    <p v-else class="muted">{{ t('loading') }}</p>
  </div>
</template>

<style scoped>
.warn-badge { background: var(--warn-bg); color: var(--warn); margin-inline-start: 6px; }
.notice { align-items: center; justify-content: space-between; flex-wrap: wrap; }
</style>
