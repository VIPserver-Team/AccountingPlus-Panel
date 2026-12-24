<script setup>
// One customer's details in a popup (items 15 and 16): the same view and actions as /users/:id, while the page that opened it (create, search) stays where it was.
import Modal from "./Modal.vue"
import User from "../views/User.vue"
import { t } from "../i18n"

const props = defineProps({ customerId: { type: String, required: true } })
const emit = defineEmits(["close"])
</script>

<template>
  <Modal :title="t('cp_title')" wide @close="emit('close')">
    <User :key="props.customerId" :customer-id="props.customerId" />
  </Modal>
</template>
