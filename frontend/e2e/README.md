# Browser acceptance suite

Real headless Chrome against the **built panel** (`frontend/dist`) and a **disposable synthetic backend**. Nothing here touches production, IBSng, a router, FreeRADIUS or a VPN server.

```sh
.venv/bin/python frontend/e2e/run.py              # every scenario; report in frontend/e2e/out/report.md + screenshots
.venv/bin/python frontend/e2e/run.py U03 U16      # only the scenarios whose id starts with these
.venv/bin/python frontend/e2e/run.py --dist /path/to/other/dist --out /tmp/e2e
```

Needs Node >= 22 and Google Chrome (or `CHROME_BIN`). Build the panel first (`npm --prefix frontend run build`) when the sources changed.

* `lab.py` — the real FastAPI app on a throw-away SQLite file: an ISP hierarchy, groups, customers, three routers on TEST-NET addresses (a lab Disconnect cannot reach a real device), open sessions, and one administrator per tested role (`deskhos` ISP administrator, `viewer1` read-only operator, `tgwrite`, `tgread`). It serves `dist` itself.
* `harness.mjs` — a small DevTools-protocol driver (no dependencies).
* `scenarios.mjs` — what is checked. A scenario asserts what a person sees **and** what the backend then holds; where it matters it asks the API.
* A run exits 1 when any check fails. **A passing run is a lab result: it is not a physical-phone result and not a production result.**

## Added 2026-11-23

* `scenarios-v2.mjs` holds the scenarios for the emergency VPN profiles (`U09-emergency-vpn`, `U09-emergency-vpn-staged`), Telegram at scale (`U09-bots-at-scale`, 33 bots), the Shahan page (`U07-shahan`) and the Settings module status (`U08-settings-status`); `run.mjs` runs both files.
* `NG_LAB_BACKEND=/path/to/other/checkout python frontend/e2e/run.py` runs the lab on ANOTHER checkout's backend and fixtures (read-only; add `PYTHONDONTWRITEBYTECODE=1`) while the panel under test stays this repository's `frontend/dist`. Used to test the panel against the backend release candidate before it is deployed.
* `node frontend/e2e/unit.mjs` checks the pure request-body helpers of the emergency VPN screens.
* The lab has no VPN helper, no remote panel access and no WireGuard peer, so those answers are the backend's honest refusals; the scenarios assert that the screen says exactly that.
