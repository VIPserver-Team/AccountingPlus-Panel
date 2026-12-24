<script setup>
// The Owner's apps and tutorials for ONE protocol, read from the registry on every page load: Android and iPhone side by side, each app with its official download link, the VIPServer
// guide and an optional video. Plain https links that open in a new tab with no referrer; nothing here is fetched by the page.
import { computed } from "vue"
import { t } from "../i18n"
import Icon from "./Icon.vue"

const props = defineProps({ guides: { type: Object, default: null }, protocol: { type: String, required: true }, steps: { type: String, default: "" }, open: { type: Boolean, default: true } })
// what the primary button of a link is called: a store/app page, a direct file, or a profile
const appLabel = (url) => (/\.ovpn(\?|$)/i.test(url) ? t("p2_getProfile") : /\.apk(\?|$)/i.test(url) ? t("p2_getApk") : t("p2_getApp"))
const platforms = computed(() => ["android", "ios"].map((key) => ({ key, apps: props.guides?.[key] || [] })))
const how = (platform) => String(t("p2_s_" + (props.steps || props.protocol) + "_" + platform)).split("|").filter((line) => line && !line.startsWith("p2_s_"))
const has = computed(() => platforms.value.some((p) => p.apps.length))
</script>

<template>
  <details class="guides" :data-guides="protocol" :open="open">
    <summary class="guides-title">{{ t('p2_apps') }}</summary>
    <div class="guides-cols">
      <section v-for="p in platforms" :key="p.key" class="guides-col" :data-platform="p.key">
        <b class="guides-platform">{{ t('p2_' + p.key) }}</b>
        <ol v-if="how(p.key).length" class="guides-steps"><li v-for="(line, i) in how(p.key)" :key="i">{{ line }}</li></ol>
        <ul v-if="p.apps.length" class="guides-apps">
          <li v-for="(app, i) in p.apps" :key="i" class="guides-app">
            <b>{{ app.app_name }}</b>
            <span v-if="app.note" class="hint">{{ app.note }}</span>
            <span class="guides-links">
              <a v-if="app.app_url" class="btn-link" :href="app.app_url" target="_blank" rel="noopener noreferrer" data-action="app-link"><Icon name="download" :size="13" /> {{ appLabel(app.app_url) }}</a>
              <a v-if="app.guide_url" class="btn-link" :href="app.guide_url" target="_blank" rel="noopener noreferrer" data-action="guide-link"><Icon name="info" :size="13" /> {{ t('p2_guide') }}</a>
              <a v-if="app.video_url" class="btn-link" :href="app.video_url" target="_blank" rel="noopener noreferrer" data-action="video-link"><Icon name="eye" :size="13" /> {{ t('p2_video') }}</a>
            </span>
          </li>
        </ul>
        <p v-else-if="!has" class="hint">{{ t('p2_noApps') }}</p>
      </section>
    </div>
  </details>
</template>

<style scoped>
.guides { margin-block-start: 6px; padding-block-start: 10px; border-block-start: 1px dashed var(--line-strong); display: grid; gap: 8px; }
.guides-title { font-weight: 600; font-size: 14px; color: var(--ink-2); cursor: pointer; }
.guides-cols { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 230px), 1fr)); gap: 12px; }
.guides-col { display: grid; gap: 6px; align-content: start; min-width: 0; }
.guides-platform { font-size: 14px; }
.guides-steps { margin: 0; padding-inline-start: 18px; display: grid; gap: 3px; font-size: 14px; color: var(--ink-2); }
.guides-apps { list-style: none; margin: 0; padding: 0; display: grid; gap: 8px; }
.guides-app { display: grid; gap: 4px; padding: 8px 10px; border: 1px solid var(--line); border-radius: var(--radius-sm); background: var(--surface-2, var(--surface)); min-width: 0; }
.guides-app b { overflow-wrap: anywhere; }
.guides-links { display: flex; flex-wrap: wrap; gap: 6px; }
.btn-link { display: inline-flex; align-items: center; gap: 5px; padding: 5px 10px; border: 1px solid var(--line-strong); border-radius: var(--radius-sm); font-size: 14px; text-decoration: none; color: var(--accent); background: var(--surface); }
</style>
