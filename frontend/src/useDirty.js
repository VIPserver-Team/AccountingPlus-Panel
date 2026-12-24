import { computed, onBeforeUnmount, onMounted, ref } from "vue"
import { onBeforeRouteLeave } from "vue-router"
import { t } from "./i18n"

// Unsaved-change protection for a form: `dirty` is true while the form differs from its last saved snapshot; leaving the page
// (a link, the back button, closing the tab) asks once. Call markClean() after a successful save or when the form is loaded.
export function useDirty(source) {
  const snapshot = ref(JSON.stringify(source.value))
  const dirty = computed(() => JSON.stringify(source.value) !== snapshot.value)
  const markClean = () => { snapshot.value = JSON.stringify(source.value) }
  const warn = (event) => { if (dirty.value) { event.preventDefault(); event.returnValue = "" } }
  onMounted(() => window.addEventListener("beforeunload", warn))
  onBeforeUnmount(() => window.removeEventListener("beforeunload", warn))
  onBeforeRouteLeave(() => (dirty.value ? window.confirm(t("unsavedLeave")) : true))
  return { dirty, markClean }
}
