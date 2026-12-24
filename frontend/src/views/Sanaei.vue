<script setup>
import { onDataChanged } from "../changes"
import { computed, defineAsyncComponent, onMounted, onBeforeUnmount, ref, watch } from 'vue'
import { sanaeiMessage as say, sanaeiStep } from '../sanaeiMessages'
import { useRoute } from 'vue-router'
import SanaeiConnectDialog from '../components/SanaeiConnectDialog.vue'
import { api } from '../api'
import { isOwner, loadMe, loadServerAccess, loadAssignments as loadIspAssignments, mayServer, post } from '../manage'
import Modal from '../components/Modal.vue'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import RasForm from '../components/RasForm.vue'
import ServerIsps from '../components/ServerIsps.vue'
import FreshPasswordDialog from '../components/FreshPasswordDialog.vue'
import SanaeiProxyDialog from '../components/SanaeiProxyDialog.vue'
const Advanced=defineAsyncComponent(()=>import('../components/SanaeiAdvanced.vue'))
const route=useRoute(), connectServerId=ref('')
const panels=ref([]),servers=ref([]),error=ref(''),notice=ref(''),loaded=ref(false),busy=ref(false),dialog=ref(''),selected=ref(null),plan=ref(null)
const ispAssignments=ref({})
const credentials=ref(null), fresh=ref(false), typedName=ref('')
const mayPanel=(permission,panel)=>mayServer(permission,{kind:'panel',id:panel.id,ssh_server_id:panel.ssh_server_id})
const domain=ref(''),serverId=ref(''),protocols=ref(['vless','vmess','trojan','shadowsocks']),job=ref(null)
let timer=null,alive=true
const server=computed(()=>servers.value.find(row=>row.id===serverId.value))
const source=(p)=>{const saved=servers.value.find(s=>s.id===p.ssh_server_id)?.name;if(saved)return saved;try{return new URL(p.endpoint).hostname}catch{return '—'}}
async function load(){
  try{const results=await Promise.all([api('/api/sanaei/panels'),isOwner()?api('/api/tunnels/servers'):Promise.resolve({items:[]})]);panels.value=results[0].items;servers.value=results[1].items;if(isOwner())ispAssignments.value=await loadIspAssignments()}catch(exc){error.value=say(exc)}finally{loaded.value=true}
}
function close(){dialog.value='';clearTimeout(timer);job.value=null;credentials.value=null;domain.value=''}
async function action(panel,name){
  selected.value=panel;error.value='';domain.value=panel.access?.domain || ''
  if(name==='credentials'){dialog.value='credentials';credentials.value=null;try{const result=await post('/api/ras/endpoint/'+panel.id+'/reveal-credentials');if(dialog.value==='credentials' && selected.value?.id===panel.id)credentials.value=result}catch(exc){if(String(exc.message).includes('fresh_authorization_required')){dialog.value='';fresh.value=true}else error.value=say(exc)}return}
  if(['edit','advanced','route','isp','domain'].includes(name)){dialog.value=name;return}
  busy.value=true
  try{
    if(name==='delete'){typedName.value='';plan.value=await post('/api/ras/endpoint/'+panel.id+'/detach/preview')}
    else{job.value=await post('/api/sanaei/panels/'+panel.id+'/jobs/'+(name==='test'?'test':'sync'));dialog.value='operation';await poll()}
  }catch(exc){error.value=say(exc)}finally{busy.value=false}
}
async function remove(){busy.value=true;try{job.value=await post('/api/ras/endpoint/'+selected.value.id+'/detach',{confirm_name:typedName.value});plan.value=null;dialog.value='operation';await poll()}catch(exc){error.value=say(exc)}finally{busy.value=false}}
async function poll(){
  if(!alive||!job.value)return
  try{job.value=await api('/api/jobs/'+job.value.id);if(['queued','running'].includes(job.value.state))timer=setTimeout(poll,1200);else{await load();if(job.value.state==='failed')error.value=say(new Error(job.value.error));else if(job.value.result?.verification?.ok===false)error.value='اتصال API برقرار است؛ بررسی سرویس‌ها کامل نشد.';else notice.value='عملیات انجام شد.'}}catch(exc){error.value=say(exc)}
}
async function install(){busy.value=true;error.value='';try{job.value=await post('/api/sanaei/servers/'+serverId.value+'/install',{domain:domain.value,protocols:protocols.value,confirm_name:server.value.name});await poll()}catch(exc){error.value=say(exc)}finally{busy.value=false}}
async function access(){busy.value=true;error.value='';try{job.value=await post('/api/sanaei/panels/'+selected.value.id+'/access',{domain:domain.value});await poll()}catch(exc){error.value=say(exc)}finally{busy.value=false}}
onDataChanged(["/api/sanaei", "/api/tunnels"], load)
onMounted(async()=>{await loadMe();await loadServerAccess();await load();if(route.query.connect){connectServerId.value=String(route.query.connect);dialog.value='add'}})
watch(()=>route.query.connect,value=>{if(value){connectServerId.value=String(value);dialog.value='add'}})
onBeforeUnmount(()=>{alive=false;clearTimeout(timer)})
</script>
<template>
<div class="sanaei-page">
<header class="sanaei-toolbar"><button v-if="isOwner()" class="primary" @click="dialog='install'" data-action="install-sanaei">نصب سنایی</button><button v-if="isOwner()" @click="connectServerId='';dialog='add'" data-action="add-existing-panel">افزودن پنل موجود</button><button class="quiet" @click="load">به‌روزرسانی</button></header>
<p v-if="error" class="error" role="alert">{{ error }}</p><p v-else-if="notice" class="notice" role="status">{{ notice }}</p><p v-if="!loaded">در حال دریافت…</p>
<div v-else class="table-wrap"><table class="list sanaei-list" data-section="panels"><thead><tr><th>پنل / دامنه</th><th>سرور</th><th>وضعیت</th><th>مشتری</th><th>خروجی فعال</th><th>عملیات</th></tr></thead><tbody>
<tr v-for="panel in panels" :key="panel.id"><td><strong>{{ panel.name }}</strong><br/><bdi class="muted">{{ panel.access?.domain || 'دامنه تنظیم نشده' }}</bdi></td><td>{{ source(panel) }}</td><td><span :class="{error:panel.health_state==='degraded'}">{{ panel.status==='disabled'?'غیرفعال':panel.health_state==='ok'?'سالم':panel.health_state==='degraded'?'نیاز به بررسی':'بررسی نشده' }}</span><br/><small>{{ panel.last_error ? 'اتصال نیاز به بررسی دارد' : '' }}</small></td><td>{{ panel.customers }}</td><td>{{ panel.carrying_name || (panel.default_route?.mode==='TUNNEL' || panel.tunnel_group?.length ? 'خروجی آماده نیست':'مستقیم') }}</td><td><div class="sanaei-actions">
<a v-if="panel.access?.url" :href="panel.access.url" target="_blank" rel="noopener noreferrer" data-action="open-panel">بازکردن پنل</a><button v-else class="quiet" :disabled="!isOwner()" @click="action(panel,'domain')">تنظیم دسترسی</button>
<button v-if="isOwner()" class="primary" :disabled="panel.status==='disabled'" @click="selected=panel;dialog='proxy'" data-action="add-proxy">افزودن پروکسی</button>
<select aria-label="عملیات پنل" :disabled="busy" @change="action(panel,$event.target.value);$event.target.value=''" data-action="panel-menu"><option value="">بیشتر…</option><option v-if="mayPanel('servers.edit', panel)" value="edit">ویرایش</option><option v-if="mayPanel('servers.operate',panel)" value="test">آزمایش اتصال</option><option v-if="isOwner()" value="sync">همگام‌سازی</option><option v-if="isOwner()" value="route">گروه تونل</option><option v-if="isOwner()" value="domain">دامنهٔ دسترسی</option><option v-if="isOwner()" value="credentials">مشاهدهٔ ورود پنل</option><option v-if="isOwner()" value="isp">اختصاص ISP</option><option value="advanced">مشتریان و تنظیمات پیشرفته</option><option v-if="isOwner()" value="delete">حذف</option></select>
</div></td></tr><tr v-if="!panels.length"><td colspan="6">هنوز پنلی ثبت نشده است.</td></tr>
</tbody></table></div>
<SanaeiConnectDialog v-if="dialog==='add'" :servers="servers" :server-id="connectServerId" @close="close" @saved="close();load()" />
<RasForm v-if="dialog==='edit'" mode="edit" :row="selected" @close="close" @saved="close();load()" />
<SanaeiProxyDialog v-if="dialog==='proxy'" :panel="selected" @close="close" @done="load" />
<div v-if="isOwner() && dialog==='isp'" class="sanaei-isp"><ServerIsps kind="panel" :target-id="selected.id" :name="selected.name" :isps="ispAssignments['panel:'+selected.id] || []" :auto-open="true" @closed="close" @changed="close();load()" /></div>
<Modal v-if="['advanced','route'].includes(dialog)" :title="selected.name" wide @close="close"><Advanced :panel-id="selected.id" /></Modal>
<Modal v-if="['install','domain','operation'].includes(dialog)" :title="dialog==='install'?'نصب سنایی':dialog==='operation'?'پیشرفت عملیات':'دامنهٔ دسترسی پنل'" @close="close">
<form v-if="!job" class="stack" @submit.prevent="dialog==='install'?install():access()">
<label v-if="dialog==='install'">سرور<select v-model="serverId" required><option value="" disabled>انتخاب کنید</option><option v-for="s in servers" :key="s.id" :value="s.id">{{ s.name }} — {{ s.host }}</option></select></label>
<label>دامنه<input v-model.trim="domain" dir="ltr" required placeholder="panel.example.com" /></label>
<fieldset v-if="dialog==='install'" class="protocols"><legend>پروتکل‌ها</legend><label v-for="p in ['vless','vmess','trojan','shadowsocks']" :key="p"><input v-model="protocols" type="checkbox" :value="p" /><bdi>{{ p.toUpperCase() }}</bdi></label></fieldset>
<p v-if="dialog==='install' && server" class="muted">سنایی و دسترسی HTTPS روی {{ server.name }} تنظیم می‌شود؛ تونل تازه‌ای ساخته نمی‌شود.</p>
<button class="primary" :disabled="busy || (dialog==='install' && (!server || !protocols.length))">{{ dialog==='install'?'نصب':'تنظیم دسترسی' }}</button>
</form>
<section v-if="job" aria-live="polite"><p>{{ ['queued','running'].includes(job.state)?'در حال انجام…':job.state==='succeeded'?'انجام شد':'عملیات کامل نشد' }}</p><ol><li v-for="(step,i) in job.steps" :key="i">{{ sanaeiStep(step.step) }} — {{ step.status==='ok'?'انجام شد':step.status==='failed'?'ناموفق':'در حال بررسی' }}</li></ol></section>
<p v-if="error" class="error" role="alert">{{ error }}</p>
</Modal>
<Modal v-if="dialog==='credentials'" title="ورود پنل" @close="close">
<template v-if="credentials"><label>نام کاربری<input :value="credentials.username" readonly dir="ltr" /></label><label>گذرواژه<input :value="credentials.password" readonly dir="ltr" autocomplete="off" /></label></template><p v-if="error" class="error">{{ error }}</p>
</Modal>
<ConfirmDialog v-if="plan" :title="'حذف '+selected.name" confirm-label="حذف" :confirm-disabled="typedName !== selected.name" :busy="busy" @cancel="plan=null" @confirm="remove"><p>پنل از فهرست مدیریت جدا می‌شود؛ حساب مشتریان حفظ می‌شود. برای تأیید، نام پنل را وارد کنید.</p><input v-model="typedName" autocomplete="off" data-field="confirm-panel-name" /></ConfirmDialog>
<FreshPasswordDialog v-if="fresh" @cancel="fresh=false" @done="fresh=false;action(selected,'credentials')" />
</div>
</template>
<style scoped>
.sanaei-toolbar{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:16px}.sanaei-toolbar h1{margin:0;margin-inline-end:auto;font-size:23px}
.sanaei-list{width:100%;table-layout:fixed}.sanaei-list th:first-child{width:22%}.sanaei-list th:last-child{width:34%}.sanaei-list td{overflow-wrap:anywhere;vertical-align:middle;padding:10px 8px}
.sanaei-actions{display:flex;gap:6px;align-items:center;flex-wrap:wrap}.sanaei-actions button,.sanaei-actions a,.sanaei-actions select{font-size:12px;min-height:32px;padding:5px 8px;max-width:100%}
.protocols{display:flex;flex-wrap:wrap;gap:10px}.protocols label{display:flex;align-items:center;gap:4px}
@media(max-width:700px){.sanaei-list thead{display:none}.sanaei-list,.sanaei-list tbody,.sanaei-list tr,.sanaei-list td{display:block;width:100%}.sanaei-list tr{padding:10px 0;border-bottom:1px solid var(--border)}.sanaei-list td{padding:4px 8px}}
</style>
