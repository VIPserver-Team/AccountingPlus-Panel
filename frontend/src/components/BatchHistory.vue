<script setup>
import DateInput from "./DateInput.vue"
import { computed, onMounted, ref } from "vue"
import { api } from "../api"
import { errorText, t, useI18n } from "../i18n"
import { formatStamp } from "../format"
import { formatToman } from "../money"
import { can } from "../manage"
import { credentialBody, downloadFile, useFreshDownload } from "../credentialExport"
import { notify } from "../notify"
import FreshPasswordDialog from "./FreshPasswordDialog.vue"
import MultiPick from "./MultiPick.vue"
import StatusPill from "./StatusPill.vue"
import ProvisioningProgress from "./ProvisioningProgress.vue"
const props = defineProps({ resellers: Array, groups: Array })
const { locale } = useI18n()
const tr = (fa, en) => locale.value === 'fa' ? fa : en
const filters = ref({ date_from: '', date_to: '', period: '', reseller_ids: [], group_id: '', batch_id: '', username: '', match: 'contains', admin: '', source: '', status: '', min_count: '', max_count: '', order: 'date', direction: 'desc' })
const rows = ref([]), total = ref(0), page = ref(1), size = ref(25), selected = ref([]), detail = ref(null), error = ref(''), busy = ref(false)
const isps = computed(() => (props.resellers || []).map(r => ({ value: r.id, label: r.name })))
function query() {
  const p = new URLSearchParams()
  for (const [key, value] of Object.entries(filters.value)) {
    if (Array.isArray(value)) for (const item of value) p.append(key, item)
    else if (value !== '') p.set(key, value)
  }
  return p
}
async function search(target=1) {
  busy.value=true; error.value=''
  try {
    const p=query();p.set('page',target);p.set('page_size',size.value)
    const r=await api('/api/customers/batches?'+p)
    rows.value=r.items;total.value=r.total;page.value=target;selected.value=[]
  } catch (exc) { error.value=errorText(exc.message) }
  finally { busy.value=false }
}
async function view(id, target=1) {
  try { detail.value=await api('/api/customers/batches/'+id+'?page='+target+'&page_size=50') }
  catch (exc) { error.value=errorText(exc.message) }
}
async function download(format, ids=selected.value) {
  busy.value=true;error.value=''
  try {
    const p=query(), f={}
    for (const [key,value] of p) { if (key==='reseller_ids') (f[key] ||= []).push(value); else f[key]=value }
    const response=await fetch('/api/customers/batches/export',{method:'POST',headers:{'content-type':'application/json',authorization:'Bearer '+localStorage.getItem('ng-token')},body:JSON.stringify({format,ids,filters:ids.length?{}:f,locale:locale.value})})
    if (!response.ok) { const r=await response.json(); throw new Error(r.detail || 'request_failed') }
    const blob=await response.blob(), href=URL.createObjectURL(blob), link=document.createElement('a')
    link.href=href;link.download='creation-history.'+format;link.click();URL.revokeObjectURL(href)
  } catch (exc) { error.value=errorText(exc.message) }
  finally { busy.value=false }
}
const dl = useFreshDownload()
const includeLinks = ref(false)
const credExport = (format) => dl.run(() => downloadFile("/api/customers/batches/" + detail.value.id + "/credentials-export", credentialBody(format, locale.value, { include_links: includeLinks.value && can("customers.config.share") }), "credentials." + format))
const canCred = (format) => can("customers.password.reveal") && can(format === "pdf" ? "customers.export.credentials_pdf" : "customers.export.credentials_xlsx")
onMounted(() => search())
</script>
<template>
  <section class="card" data-module="batch-history">
    <div class="card-head">{{ tr('تاریخچه ساخت گروهی','Saved customer adds') }}<span class="spacer"/><button :disabled="busy" @click="download('xlsx')">{{ tr('خروجی Excel','Export Excel') }}</button><button :disabled="busy" @click="download('pdf')">{{ tr('خروجی PDF','Export PDF') }}</button></div>
    <p class="hint">{{ tr('همه زمان‌ها به وقت تهران است. خروجی‌ها شامل رمز یا اطلاعات محرمانه نیستند. انتخاب ردیف‌ها: خروجی موارد منتخب؛ بدون انتخاب: خروجی جستجو.', 'All times use Asia/Tehran. Exports exclude credentials. Select rows to export selected batches, or leave selection empty to export the current search.') }}</p>
    <form class="batch-history-filters" @submit.prevent="search(1)">
      <label>{{ tr('بازه','Period') }}<select v-model="filters.period"><option value="">{{ tr('سفارشی / همه','Custom / all') }}</option><option value="today">{{ tr('امروز','Today') }}</option><option value="week">{{ tr('این هفته (از شنبه)','This week (Saturday)') }}</option><option value="month">{{ tr('این ماه','This month') }}</option><option value="last_month">{{ tr('ماه قبل','Last month') }}</option></select></label>
      <label>{{ tr('از تاریخ','From') }}<DateInput v-model="filters.date_from"  :disabled="!!filters.period" /></label><label>{{ tr('تا تاریخ','To') }}<DateInput v-model="filters.date_to"  :disabled="!!filters.period" /></label>
      <MultiPick v-model="filters.reseller_ids" :options="isps" label="ISP"/>
      <label>{{ tr('گروه','Group') }}<select v-model="filters.group_id"><option value="">{{ tr('همه','All') }}</option><option v-for="g in groups" :key="g.id" :value="g.id">{{ g.name }}</option></select></label>
      <label>Batch ID<input v-model="filters.batch_id" class="tech"></label><label>{{ tr('نام کاربری','Username') }}<input v-model="filters.username" class="tech"></label>
      <label>{{ tr('نوع جستجو','Match') }}<select v-model="filters.match"><option value="contains">{{ tr('شامل','Contains') }}</option><option value="exact">{{ tr('دقیق','Exact') }}</option></select></label>
      <label>{{ tr('مدیر','Administrator') }}<input v-model="filters.admin"></label><label>{{ tr('نوع','Type') }}<select v-model="filters.source"><option value="">{{ tr('همه','All') }}</option><option>web</option><option>telegram</option><option>legacy</option></select></label>
      <label>{{ tr('وضعیت','Status') }}<select v-model="filters.status"><option value="">{{ tr('همه','All') }}</option><option v-for="s in ['completed','partial','failed','processing','legacy']" :key="s">{{ s }}</option></select></label>
      <label>{{ tr('حداقل تعداد','Minimum count') }}<input v-model="filters.min_count" type="number" min="0"></label><label>{{ tr('حداکثر تعداد','Maximum count') }}<input v-model="filters.max_count" type="number" min="0"></label>
      <label>{{ tr('مرتب‌سازی','Sort') }}<select v-model="filters.order"><option value="date">{{ tr('تاریخ','Date') }}</option><option value="isp">ISP</option><option value="count">{{ tr('تعداد','Count') }}</option><option value="username">{{ tr('نام کاربری','Username') }}</option></select></label><label>{{ tr('جهت','Direction') }}<select v-model="filters.direction"><option value="desc">{{ tr('نزولی','Descending') }}</option><option value="asc">{{ tr('صعودی','Ascending') }}</option></select></label>
      <button type="submit" class="primary" :disabled="busy">{{ tr('جستجو','Search') }}</button>
    </form>
    <p v-if="error" class="error" role="alert">{{ error }}</p><p v-if="busy" role="status">{{ tr('در حال خواندن…','Loading…') }}</p>
    <div class="table-wrap"><table class="list"><thead><tr><th/><th>{{ tr('تاریخ','Date') }}</th><th>ISP</th><th>{{ tr('گروه','Group') }}</th><th>{{ tr('مدیر','Admin') }}</th><th>{{ tr('نوع','Type') }}</th><th>{{ tr('تعداد','Count') }}</th><th>{{ tr('وضعیت','Status') }}</th><th/></tr></thead><tbody>
      <tr v-for="row in rows" :key="row.id"><td><input type="checkbox" v-model="selected" :value="row.id" :aria-label="row.id"></td><td>{{ formatStamp(row.created_at) }}<small class="cell-sub tech">{{ row.id }}</small></td><td>{{ row.isp || '—' }}</td><td>{{ row.group || '—' }}</td><td>{{ row.admin || '—' }}</td><td>{{ row.source }}</td><td>{{ row.created_count }} / {{ row.requested_count ?? '—' }}</td><td><StatusPill :state="row.status"/></td><td><button @click="view(row.id)">{{ tr('مشاهده','View') }}</button></td></tr>
    </tbody></table></div>
    <p v-if="!busy && !rows.length" class="hint">{{ tr('سابقه‌ای یافت نشد.','No batches found.') }}</p>
    <div class="pager"><button :disabled="page<=1||busy" @click="search(page-1)">{{ tr('قبلی','Previous') }}</button><span>{{ page }} / {{ Math.max(1,Math.ceil(total/size)) }} · {{ total }}</span><button :disabled="page*size>=total||busy" @click="search(page+1)">{{ tr('بعدی','Next') }}</button><label>{{ tr('تعداد در صفحه','Per page') }}<select v-model.number="size" @change="search(1)"><option :value="25">25</option><option :value="50">50</option><option :value="100">100</option></select></label></div>
  </section>
  <div v-if="detail" class="batch-history-backdrop" @click.self="detail=null" @keydown.esc="detail=null">
    <section class="card batch-history-dialog" role="dialog" aria-modal="true" :aria-label="tr('جزئیات دسته','Batch details')" tabindex="-1">
      <div class="card-head">{{ tr('جزئیات دسته','Batch details') }}<span class="spacer"/><button @click="detail=null">{{ tr('بستن','Close') }}</button></div>
      <p class="tech">{{ detail.id }}</p><p>{{ detail.isp }} / {{ detail.group }} / {{ detail.admin }} / {{ formatStamp(detail.created_at) }}</p>
      <p>{{ detail.status }} · {{ tr('موفق','Created') }} {{ detail.created_count }} · {{ tr('ناموفق','Failed') }} {{ detail.failed_count }}</p>
      <p v-if="detail.last_error" class="error">{{ errorText(detail.last_error) }}</p><p v-if="detail.comment">{{ detail.comment }}</p>
      <p v-if="detail.financial">{{ tr('قیمت هر مشتری','Unit price') }}: {{ formatToman(detail.financial.unit_amount,detail.financial.currency) }} · {{ tr('کسرشده (تومان)','Charged (Toman)') }}: {{ formatToman(detail.financial.total_charged,detail.financial.currency) }}<small class="cell-sub tech">{{ detail.financial.ledger_refs.join(', ') }}</small></p>
      <div class="row wrap-btns"><button @click="download('xlsx',[detail.id])">Excel</button><button @click="download('pdf',[detail.id])">PDF</button></div>
      <ProvisioningProgress :key="detail.id" :batch-id="detail.id" quiet />
      <div v-if="canCred('pdf') || canCred('xlsx')" class="cred-box" data-section="credential-exports">
        <p class="notice" role="note"><b>{{ t('dx_title') }}.</b> {{ t('dx_warn') }}</p>
        <div class="row wrap-btns">
          <button v-if="canCred('xlsx')" type="button" class="primary" data-action="export-credentials-xlsx" :disabled="dl.state.busy" @click="credExport('xlsx')">{{ t('dx_xlsxBatch') }}</button>
          <button v-if="canCred('pdf')" type="button" class="primary" data-action="export-credentials-pdf" :disabled="dl.state.busy" @click="credExport('pdf')">{{ t('dx_pdfBatch') }}</button>
        </div>
        <label v-if="can('customers.config.share')" class="check"><input v-model="includeLinks" type="checkbox" data-field="include-links" /> {{ t('dx_includeLinks') }}</label>
        <p v-if="dl.state.error" class="error" role="alert" data-field="export-error">{{ dl.state.error }}</p>
        <p v-else-if="dl.state.done" class="hint" role="status">{{ t(dl.state.done) }}</p>
      </div>
      <FreshPasswordDialog v-if="dl.state.pending" @done="dl.confirmed()" @cancel="dl.cancel()" />
      <div class="table-wrap"><table class="list dense"><thead><tr><th>{{ tr('نام کاربری','Username') }}</th><th>{{ tr('نتیجه','Result') }}</th><th>{{ tr('وضعیت فعلی','Current status') }}</th><th>{{ tr('علت','Reason') }}</th></tr></thead><tbody><tr v-for="item in detail.items" :key="item.username"><td class="tech">{{ item.username }}</td><td>{{ item.result }}</td><td>{{ item.current_status || '—' }}</td><td>{{ item.reason }}</td></tr></tbody></table></div>
      <div class="pager"><button :disabled="detail.page<=1" @click="view(detail.id,detail.page-1)">{{ tr('قبلی','Previous') }}</button><span>{{ detail.page }} / {{ Math.max(1,Math.ceil(detail.total/detail.page_size)) }}</span><button :disabled="detail.page*detail.page_size>=detail.total" @click="view(detail.id,detail.page+1)">{{ tr('بعدی','Next') }}</button></div>
    </section>
  </div>
</template>
<style scoped>
.batch-history-filters { display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:.7rem;align-items:end;margin-block:1rem }
.batch-history-filters label { display:flex;flex-direction:column;gap:.3rem;min-width:0 }
.batch-history-backdrop { position: fixed; inset: 0; background: var(--scrim); -webkit-backdrop-filter: blur(3px); backdrop-filter: blur(3px); z-index: 90; display: grid; place-items: center; padding: 16px }
.batch-history-dialog { width:min(100%,900px);max-height:90dvh;overflow:auto }
[data-module="batch-history"] > .card-head { flex-wrap: wrap; gap: 6px 8px }                /* the title and the two export buttons wrap on a narrow pane instead of running past the card */
.cred-box { display:grid;gap:.5rem;margin-block:.8rem;padding:.7rem .8rem;border:1px solid var(--warn);border-radius:var(--radius-sm);background:var(--warn-bg) }
.cred-box .row { flex-wrap: wrap }
</style>
