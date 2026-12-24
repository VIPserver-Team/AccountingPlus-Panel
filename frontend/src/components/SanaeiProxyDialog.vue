<script setup>
import { computed, onMounted, onBeforeUnmount, ref, watch } from 'vue'
import Modal from './Modal.vue'
import { sanaeiMessage as say, sanaeiStep } from '../sanaeiMessages'
import { api, newKey } from '../api'
import { post } from '../manage'
const props=defineProps({panel:{type:Object,required:true}})
const emit=defineEmits(['close','done'])
const type=ref('customer'), query=ref(''), choices=ref([]), target=ref(''), protocols=ref(['vless']), preview=ref(null), job=ref(null), busy=ref(false), error=ref('')
const supported=['vless','vmess','trojan','shadowsocks']
let timer=null, searchTimer=null, previewTimer=null, alive=true, revision=0, key=newKey()
const body=computed(()=>({target_type:type.value,target_id:target.value,protocols:protocols.value}))
const running=computed(()=>job.value && ['queued','running'].includes(job.value.status))
const storage='sanaei-job:'+props.panel.id
async function search(){
  const rev=++revision; target.value=''; preview.value=null
  try {
    const result=await api(type.value==='customer'?'/api/customers?q='+encodeURIComponent(query.value)+'&page_size=20':'/api/groups')
    if(alive && rev===revision) choices.value=(result.items||[]).filter(row=>type.value==='customer'||row.name.toLowerCase().includes(query.value.toLowerCase()))
  }catch(exc){if(alive && rev===revision) error.value=say(exc)}
}
watch(type,()=>{revision++;choices.value=[];target.value='';preview.value=null;clearTimeout(searchTimer);search()})
watch(query,()=>{revision++;choices.value=[];target.value='';preview.value=null;clearTimeout(searchTimer);searchTimer=setTimeout(search,250)})
watch(body,()=>{
  key=newKey(); preview.value=null;clearTimeout(previewTimer)
  const snapshot=JSON.stringify(body.value)
  if(target.value && protocols.value.length) previewTimer=setTimeout(async()=>{
    try{const result=await post('/api/sanaei/panels/'+props.panel.id+'/proxy/preview',JSON.parse(snapshot));if(alive && JSON.stringify(body.value)===snapshot) preview.value=result}catch(exc){error.value=say(exc)}
  },200)
},{deep:true})
async function poll(){
  if(!alive || !job.value)return
  try{job.value=await api('/api/sanaei/proxy-jobs/'+job.value.id);if(!running.value)emit('done')}catch(exc){error.value=say(exc);return}
  if(running.value)timer=setTimeout(poll,1200)
}
async function create(){
  busy.value=true;error.value=''
  try{job.value=await post('/api/sanaei/panels/'+props.panel.id+'/proxy',{...body.value,idempotency_key:key,preview_fingerprint:preview.value.fingerprint});sessionStorage.setItem(storage,job.value.id);await poll()}catch(exc){error.value=say(exc)}finally{busy.value=false}
}
async function retry(){busy.value=true;try{job.value=await post('/api/sanaei/proxy-jobs/'+job.value.id+'/retry');await poll()}catch(exc){error.value=say(exc)}finally{busy.value=false}}
onMounted(async()=>{await search();const saved=sessionStorage.getItem(storage);if(saved){try{job.value=await api('/api/sanaei/proxy-jobs/'+saved);if(running.value)await poll()}catch{sessionStorage.removeItem(storage)}}})
onBeforeUnmount(()=>{alive=false;revision++;clearTimeout(timer);clearTimeout(searchTimer);clearTimeout(previewTimer)})
</script>
<template>
<Modal title="افزودن پروکسی" @close="emit('close')">
  <p><b>{{ panel.name }}</b></p>
  <form v-if="!running" class="stack" @submit.prevent="create">
    <label>نوع مقصد<select v-model="type"><option value="customer">مشتری</option><option value="group">تمام مشتریان گروه</option></select></label>
    <label>جست‌وجو<input v-model="query" autocomplete="off" data-testid="proxy-search" /></label>
    <label>{{ type==='group'?'گروه':'مشتری' }}<select v-model="target" required data-testid="proxy-target"><option value="" disabled>انتخاب کنید</option><option v-for="row in choices" :key="row.id" :value="row.id">{{ row.username || row.name }}</option></select></label>
    <fieldset class="proxy-protocols"><legend>پروتکل‌ها</legend><label v-for="protocol in supported" :key="protocol"><input v-model="protocols" type="checkbox" :value="protocol" /> <bdi>{{ protocol.toUpperCase() }}</bdi></label></fieldset>
    <p v-if="preview" data-testid="proxy-preview">{{ preview.eligible }} مشتری واجد شرایط · {{ preview.skipped }} بدون تغییر · <bdi>{{ protocols.map(p=>p.toUpperCase()+': '+(preview.protocol_counts?.[p] ?? 0)).join(' / ') }}</bdi></p>
    <button class="primary" :disabled="busy || !preview || !preview.eligible" data-testid="proxy-create">ایجاد</button>
  </form>
  <section v-if="job" class="stack" aria-live="polite" data-testid="proxy-progress">
    <progress :max="job.total || 1" :value="job.done" />
    <p>{{ job.done }} از {{ job.total }} · موفق {{ job.succeeded }} · بدون تغییر {{ job.skipped }} · ناموفق {{ job.failed }}</p>
    <p v-if="running">در حال انجام؛ بستن این پنجره کار را متوقف نمی‌کند.</p>
    <ul v-if="job.failures.length"><li v-for="item in job.failures" :key="item.customer_id"><bdi>{{ item.username }}</bdi> — {{ say(new Error(item.reason)) }}</li></ul>
    <button v-if="!running && (job.failed || job.done<job.total)" :disabled="busy" @click="retry">تلاش دوباره فقط برای موارد ناموفق</button>
  </section>
  <p v-if="error" class="error" role="alert">{{ error }}</p>
</Modal>
</template>
<style scoped>
.proxy-protocols{display:flex;flex-wrap:wrap;gap:12px;border:1px solid var(--border);border-radius:8px;padding:10px}
.proxy-protocols label{display:flex;align-items:center;gap:5px}progress{width:100%}ul{padding-inline-start:18px}
</style>
