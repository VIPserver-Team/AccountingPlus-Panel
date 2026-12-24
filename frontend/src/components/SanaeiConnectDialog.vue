<script setup>
import { reactive, ref, onBeforeUnmount } from 'vue'
import Modal from './Modal.vue'
import { post } from '../manage'
import { sanaeiMessage } from '../sanaeiMessages'
const props=defineProps({servers:{type:Array,default:()=>[]},serverId:{type:String,default:''}})
const emit=defineEmits(['close','saved'])
const form=reactive({name:'',mode:props.serverId?'server':'url',endpoint:'',ssh_server_id:props.serverId,panel_port:2053,web_base_path:'',username:'',password:''})
const busy=ref(false),error=ref(''),tested=ref(false)
function body(){const value={kind:'sanaei',name:form.name.trim(),username:form.username,password:form.password};return form.mode==='server'?{...value,ssh_server_id:form.ssh_server_id,panel_port:Number(form.panel_port),web_base_path:form.web_base_path.trim()}: {...value,endpoint:form.endpoint.trim()}}
async function run(save){busy.value=true;error.value='';tested.value=false;try{const result=await post(save?'/api/ras':'/api/ras/probe',body());if(save){form.password='';emit('saved',result)}else tested.value=true}catch(exc){error.value=sanaeiMessage(exc)}finally{busy.value=false}}
onBeforeUnmount(()=>{form.password=''})
</script>
<template>
<Modal title="افزودن پنل سنایی موجود" @close="emit('close')">
<form class="stack" @submit.prevent="run(true)" @input="tested=false">
<label>نام پنل<input v-model.trim="form.name" minlength="2" maxlength="128" required data-field="panel-name" /></label>
<label>روش اتصال<select v-model="form.mode"><option value="url">نشانی HTTPS</option><option value="server">سرور SSH ثبت‌شده</option></select></label>
<label v-if="form.mode==='url'">نشانی پنل<input v-model.trim="form.endpoint" dir="ltr" type="url" required placeholder="https://panel.example.com/path/" data-field="panel-url" /></label>
<template v-else><label>سرور<select v-model="form.ssh_server_id" required><option value="" disabled>انتخاب کنید</option><option v-for="s in servers" :key="s.id" :value="s.id">{{ s.name }}</option></select></label><div class="row"><label>پورت مدیریت<input v-model="form.panel_port" type="number" min="1" max="65535" required /></label><label>مسیر پنل<input v-model.trim="form.web_base_path" dir="ltr" placeholder="path" /></label></div></template>
<div class="row"><label>نام کاربری پنل<input v-model="form.username" autocomplete="off" required data-field="panel-user" /></label><label>گذرواژهٔ پنل<input v-model="form.password" type="password" autocomplete="new-password" required data-field="panel-pass" /></label></div>
<p v-if="tested" role="status">ورود به پنل تأیید شد.</p><p v-if="error" class="error" role="alert">{{ error }}</p>
<div class="row"><button type="button" :disabled="busy || !form.username || !form.password" data-action="test-new-panel" @click="run(false)">آزمایش اتصال</button><button class="primary" :disabled="busy" data-action="save-new-panel">ذخیره</button></div>
</form>
</Modal>
</template>
