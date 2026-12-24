// Registered phone numbers, for GOD only: the backend answers 403 to everybody else, so for them these maps stay empty and no column is drawn.
import { ref } from "vue"
import { api } from "./api"
import { isOwner, loadMe, me } from "./manage"

export const phones = ref({ customers: {}, resellers: {}, items: [] })
export async function loadPhones() {
  if (!me.value) await loadMe()
  if (!isOwner()) return
  try { phones.value = await api("/api/agency/phones") } catch { /* an older backend or a lost session: no column data */ }
}
