// The state and actions of the Application page. One object holds what customers have now (read from the server), the Owner's unpublished working copy, a validated but
// unpublished .ovpn, and the outcome of the last publish. Nothing is written to the server until publish(); it uses the EXISTING endpoints only:
//   GET/PUT /api/client-app/config                       the service list (SSTP and IKEv2 subdomains; revision-checked)
//   GET     /api/client-app/openvpn-profile              status, remotes, history
//   POST    /api/client-app/openvpn-profile/validate     a dry run of an uploaded file
//   PUT     /api/client-app/openvpn-profile              publish a validated file
//   PUT     /api/client-app/openvpn-profile/enabled      turn the active profile on or off
import { computed, reactive } from "vue"
import { api } from "./api"
import { errorText } from "./i18n"
import { can } from "./manage"
import { clone, describeChanges, remoteHosts, stageAdd, stageEdit, stageMeta, stageRemove, stageToggle } from "./applicationRules.js"

export const MAX_BYTES = 512 * 1024

export function useApplication() {
  const s = reactive({
    loaded: false, config: null, rows: [], profile: null,
    pending: null,            // { name, text } of a chosen .ovpn, in memory only
    report: null,             // the dry-run answer for `pending`
    refusal: [],              // issues from a refused upload
    busy: "", error: "", result: null,
  })

  const readable = computed(() => can("clientapp.read"))
  const writable = computed(() => can("clientapp.write"))
  const serversAllowed = computed(() => can("clientapp.servers") || can("clientapp.write"))
  const serverChanges = computed(() => (s.config ? describeChanges(s.config.services, s.rows) : []))
  const profileChange = computed(() => (s.pending && s.report?.ok && !s.report.same_as_current ? { name: s.pending.name, remotes: s.report.remotes || [] } : null))
  const changeCount = computed(() => serverChanges.value.length + (profileChange.value ? 1 : 0))
  const dirty = computed(() => changeCount.value > 0)
  const hosts = computed(() => remoteHosts(s.profile))

  async function load() {
    s.error = ""
    try {
      s.config = readable.value ? await api("/api/client-app/config") : null
      s.profile = readable.value ? await api("/api/client-app/openvpn-profile") : null
    } catch (exc) { s.error = errorText(exc.message) }
    s.rows = s.config ? clone(s.config.services) : []
    s.loaded = true
  }

  const add = (protocol, typed) => { const problem = stageAdd(s.rows, protocol, typed); if (!problem) s.result = null; return problem }
  const edit = (protocol, index, typed) => { const problem = stageEdit(s.rows, protocol, index, typed); if (!problem) s.result = null; return problem }
  const toggle = (protocol, index) => { stageToggle(s.rows, protocol, index); s.result = null }
  const remove = (protocol, index) => { stageRemove(s.rows, protocol, index); s.result = null }
  const meta = (protocol, index, values) => { const problem = stageMeta(s.rows, protocol, index, values); if (!problem) s.result = null; return problem }

  /** Probe the published servers now (the server remembers each answer) and show the answers on the working copy WITHOUT discarding the Owner's unpublished edits. */
  async function checkServers() {
    s.busy = "check-servers"
    s.error = ""
    try {
      const answer = await api("/api/client-app/servers/check", { method: "POST", body: JSON.stringify({}) })
      s.config = await api("/api/client-app/config")
      const health = new Map(answer.results.map((row) => [row.protocol + "|" + row.hostname, { state: row.state, detail: row.detail, checked_at: row.checked_at }]))
      for (const entry of s.rows) for (const server of entry.servers || []) { const found = health.get(entry.protocol + "|" + server.hostname); if (found) server.health = found }
      return answer.results.length
    } catch (exc) { s.error = errorText(exc.message); return 0 } finally { s.busy = "" }
  }
  async function releaseServer(protocol, hostname) {
    s.busy = "release"
    s.error = ""
    try { return (await api("/api/client-app/servers/release", { method: "POST", body: JSON.stringify({ protocol, hostname }) })).released } catch (exc) { s.error = errorText(exc.message); return 0 } finally { s.busy = "" }
  }
  function discardServers() { s.rows = s.config ? clone(s.config.services) : [] }

  function discardFile() { s.pending = null; s.report = null; s.refusal = [] }
  function discardAll() { discardServers(); discardFile(); s.result = null }

  /** Read a chosen .ovpn file and dry-run it on the server. The file is kept in memory only; nothing is stored or published. */
  async function chooseFile(file) {
    discardFile()
    if (!file) return
    if (file.size > MAX_BYTES) { s.report = { ok: false, issues: [{ code: "openvpn_profile_too_large", line: null, detail: null }] }; return }
    s.busy = "check"
    try {
      const text = await file.text()
      s.pending = { name: file.name, text }
      s.report = await api("/api/client-app/openvpn-profile/validate", { method: "POST", body: JSON.stringify({ content: text, filename: file.name }) })
    } catch (exc) { s.error = errorText(exc.message) } finally { s.busy = "" }
  }

  async function setProfileEnabled(enabled) {
    s.busy = "toggle"
    s.error = ""
    try { s.profile = await api("/api/client-app/openvpn-profile/enabled", { method: "PUT", body: JSON.stringify({ enabled }) }) }
    catch (exc) { s.error = errorText(exc.message) } finally { s.busy = "" }
  }

  /** Publish every pending change, each through its own existing endpoint. Both revisions are re-read first: if anything moved since this page loaded, NOTHING is written. */
  async function publish() {
    if (!dirty.value || s.busy) return
    s.busy = "publish"
    s.error = ""
    s.result = null
    const parts = []
    try {
      if (serverChanges.value.length) {
        const fresh = await api("/api/client-app/config")
        if (fresh.config_revision !== s.config.config_revision) { s.result = { conflict: true, parts }; await load(); return }
      }
      if (profileChange.value) {
        const fresh = await api("/api/client-app/openvpn-profile")
        if ((fresh.revision || 0) !== (s.profile?.revision || 0)) { s.result = { conflict: true, parts }; await load(); return }
      }
      if (serverChanges.value.length) {
        try {
          s.config = await api("/api/client-app/config", { method: "PUT", body: JSON.stringify({ enabled: s.config.enabled, services: s.rows }) })
          s.rows = clone(s.config.services)
          parts.push({ key: "servers", ok: true })
        } catch (exc) { parts.push({ key: "servers", ok: false, error: errorText(exc.message) }) }
      }
      if (profileChange.value && (!parts.length || parts.every((p) => p.ok))) {
        try {
          s.profile = await api("/api/client-app/openvpn-profile", { method: "PUT", body: JSON.stringify({ content: s.pending.text, filename: s.pending.name }) })
          parts.push({ key: "openvpn", ok: true, unchanged: !!s.profile.unchanged })
          discardFile()
          s.config = await api("/api/client-app/config")                   // the upload rewrote the openvpn service and bumped the revision: stay in step with it
          s.rows = clone(s.config.services)
        } catch (exc) { parts.push({ key: "openvpn", ok: false, error: errorText(exc.message), issues: exc.detail?.issues || [] }) }
      }
      s.result = { conflict: false, parts, at: new Date().toISOString() }
    } catch (exc) { s.error = errorText(exc.message) } finally { s.busy = "" }
  }

  // reactive() unwraps the computed values, so a component reads app.dirty and app.s.rows plainly
  return reactive({ s, readable, writable, serversAllowed, serverChanges, profileChange, changeCount, dirty, hosts, load, add, edit, meta, checkServers, releaseServer, toggle, remove, discardServers, discardFile, discardAll, chooseFile, setProfileEnabled, publish })
}
