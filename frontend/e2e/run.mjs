// Entry point: node frontend/e2e/run.mjs <base-url> <out-dir> [scenario-id-prefix ...]
// Normally started by run.py, which brings the disposable lab up first. Writes report.json and report.md to <out-dir>; exits 1 if any check failed.
import { writeFileSync } from "node:fs"
import { join } from "node:path"
import { Harness, runScenarios } from "./harness.mjs"
import { scenarios as first } from "./scenarios.mjs"
import { scenarios as second } from "./scenarios-v2.mjs"
import { scenarios as third } from "./scenarios-v3.mjs"
import { scenarios as fourth } from "./scenarios-v4.mjs"
import { scenarios as fifth } from "./scenarios-v5.mjs"
import { scenarios as sixth } from "./scenarios-v6.mjs"
import { scenarios as seventh } from "./scenarios-v7.mjs"
import { scenarios as eighth } from "./scenarios-v8.mjs"
import { scenarios as ninth } from "./scenarios-v9.mjs"

import { scenarios as serverDelegation } from "./scenarios-v10.mjs"
import { scenarios as releaseFrontend } from "./scenarios-release-frontend.mjs"
import { scenarios as sanaeiScreens } from "./scenarios-sanaei.mjs"
import { scenarios as customerLinksAndGroups } from "./scenarios-private-links-wg.mjs"
import { scenarios as serversMenu } from "./scenarios-servers-menu.mjs"
import { scenarios as settingsPage } from "./scenarios-settings.mjs"
import { scenarios as personalLink } from "./scenarios-personal-link.mjs"

const scenarios = [...first, ...second, ...third, ...fourth, ...fifth, ...sixth, ...seventh, ...eighth, ...ninth, ...serverDelegation, ...customerLinksAndGroups, ...releaseFrontend, ...sanaeiScreens, ...serversMenu, ...settingsPage, ...personalLink]

const [base, outDir, ...only] = process.argv.slice(2)
if (!base || !outDir) { console.error("usage: node run.mjs <base-url> <out-dir> [scenario-id-prefix ...]"); process.exit(2) }
const h = await Harness.start(base, outDir)
await h.setViewport(1440, 900)
let results = []
try { results = await runScenarios(h, scenarios, { only: only.length ? only : undefined }) } finally { await h.close() }

const checks = results.flatMap((r) => r.checks)
const failed = checks.filter((c) => !c.ok).length + results.filter((r) => r.error).length
const summary = { generated: new Date().toISOString(), base, scenarios: results.length, passed: results.filter((r) => r.status === "PASS").length, checks: checks.length, failedChecks: failed }
writeFileSync(join(outDir, "report.json"), JSON.stringify({ summary, results }, null, 2))
const lines = [`# Browser acceptance report`, ``, `${summary.passed}/${summary.scenarios} scenarios passed, ${summary.checks - failed}/${summary.checks} checks (lab: ${base}, ${summary.generated})`, ``, `| Scenario | Package | Result | Checks | Notes |`, `|---|---|---|---|---|`]
for (const r of results) lines.push(`| ${r.id} — ${r.title} | ${r.pkg} | ${r.status} | ${r.checks.filter((c) => c.ok).length}/${r.checks.length} | ${[r.error && "ERROR: " + r.error, ...r.checks.filter((c) => !c.ok).map((c) => c.message)].filter(Boolean).join("; ").replace(/\|/g, "/")} |`)
writeFileSync(join(outDir, "report.md"), lines.join("\n") + "\n")
console.log(`\n${summary.passed}/${summary.scenarios} scenarios passed; ${summary.checks - failed}/${summary.checks} checks`)
process.exit(failed ? 1 : 0)
