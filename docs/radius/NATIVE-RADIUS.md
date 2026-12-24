# Native RADIUS data path

AccountingPlus answers RADIUS without the management API on the packet path:

```
NAS / MikroTik ──UDP──▶ FreeRADIUS 3.2 ──rlm_sql (PostgreSQL, local socket, role freerad)──▶ ng_radius.* functions ──▶ application tables
                              │  PAP / MS-CHAPv2 / EAP-MSCHAPv2 verified by FreeRADIUS against the NT hash
                              └─ per-request fallback only: ng-exec ──HTTP──▶ API (Multi-Login customers, missing credential row)
API (management)  ──writes──▶ customers, groups, ISPs, radius_credentials (same transaction), settings
RADIUS agent      ◀─NOTIFY── radius_disconnect_queue ──▶ Disconnect-Request to the NAS (outside any packet transaction)
```

## Why

Measured before the change (installed v0.1.10, schema 60): every Accounting-Request went FreeRADIUS → REST → a Python API
worker → SQLAlchemy → PostgreSQL. One Interim cost about 16.5 ms of Python CPU (10 SQL statements, ~113 ORM column objects,
statement compilation and cache-key work), PostgreSQL itself about 1 ms. Two GIL-bound API workers shared that CPU with every
management request, so callback latency and worker scheduling, not the database or FreeRADIUS, limited the stack (650 sessions
sustained; the optimized sidecar 800).

## Design

| Choice | Decision |
|---|---|
| A. FreeRADIUS native SQL (stock queries) | Not enough on its own: stock `radacct` queries do not carry AccountingPlus's policy (ISP chain, leases, quotas, idempotency). Used as the transport. |
| B. PostgreSQL policy layer | **Chosen**, together with A: `ng_radius.authorize / admit / reject / accounting` (PL/pgSQL, SECURITY DEFINER), one round trip per packet, same locks and rows as the Python engine. |
| C. Separate Python RADIUS worker | Rejected: still ~10-16 ms Python CPU per packet, same GIL scaling problem, second copy of the logic anyway. |
| D. More API workers / vCPUs | Rejected as the main fix: 1→4 workers gave 2.8× at best and kept management traffic and RADIUS in the same processes. |

Correctness is anchored to the Python implementation, which stays the reference: `tests/test_native_radius_parity.py` runs the
same Access-Requests and Accounting packets through the Python REST path and the native functions on two databases built with the
same ids and clock, and requires the same answer for every packet and identical rows afterwards (customers' usage, every session
column, quota buckets, receipt fingerprints, RADIUS audit rows, NAS epochs), including duplicates, retransmissions, late and stale
packets, gigaword and 32-bit wraps, counter resets, missing counters, NAS reboot (Accounting-On), lease expiry and revival,
unassigned EAP leases, user mismatch, quota/time/expiry/renewal/periodic buckets, disabled ISP/customer, RAS gate, protocol
overrides, Unicode user names and Disconnect-Requests. `tests/test_native_radius_concurrency.py` covers simultaneous duplicates
and logins across connections. Any later change to the Python policy that is not mirrored in `native.sql` fails these tests.

Intended differences from the Python path (documented, deliberate):

- Accounting does not evaluate the customer's protocol permissions (their only effect there is a field accounting never reads;
  the Python path would refuse every accounting packet of a customer whose stored protocol JSON is unreadable).
- PAP is verified by FreeRADIUS against the NT hash instead of Argon2. Every customer's NT hash and Argon2 hash are derived from
  the same password when it is set; MS-CHAPv2 already accepts anyone holding the NT hash, so this adds no exposure.
- Retransmitted Access-Requests are answered by FreeRADIUS's duplicate detection and by the admission's attempt key; the
  `auth_replies` cache is not written.
- The Disconnect-Request is sent by the agent right after the packet commits, not inside the Accounting request.

### Credentials

`radius_credentials(customer_id, nt_hash_ref, nt_hash)` holds the 16-byte NT hash. The secret file stays the source: an ORM flush
hook writes the row in the same transaction as `customers.nt_hash_ref` (password set, reset, import), and the agent repairs
anything that bypassed the ORM every minute. `ng_radius.authorize` only uses a row whose reference equals the customer's current
one, so a stale hash can never be accepted; a missing row sends that one request to the Python path.

### Security

- FreeRADIUS connects as PostgreSQL role `freerad` over the local socket with peer authentication (no password exists).
- `freerad` has `CONNECT` on the database, `USAGE` on schema `ng_radius` and `EXECUTE` on the five entry points only; it cannot
  read or write any table. The functions run as the schema owner with a fixed `search_path`.
- Every value FreeRADIUS interpolates into SQL is either hex (`%{hex:...}`), a decimal number, an IP address or a dictionary
  enum name: no attribute content reaches SQL text, so quoting cannot be broken by a hostile NAS or user name.

## When the API is still on the path

Accounting never goes through the API. Since `native-3` (2026-12-10) authorization does not either, the Multi-Login rule included,
with ONE exception: **the customer has no usable credential row** (none, or one for an older password reference). Then
`ng_radius.authorize` returns `fallback` and the site runs the exec bridge `ng_authorize` (for EAP `ng_nt_password` and
`ng_eap_class`), which calls `/internal/radius/authorize` for that one login. The ORM hook writes the row in the same transaction as
the password and the agent repairs anything else within a minute; `agent status` reports the count (0 on TEST).
`tests/test_native_radius_concurrency.py::test_only_a_missing_credential_takes_the_python_path` pins this.

### Multi-Login in the database (`ng_radius.concurrency_gate`)

`ng.domain.concurrency` for the RADIUS channel, ported statement by statement: when `concurrency_settings.mode` is `monitor` or
`enforce` and the rule applies to the customer (scope `all`, or the customer in `concurrency_scope`), admit counts every connection
that uses the customer's effective Multi-Login (group value, customer override, ISP ceiling: the same `session_cap` the cap check uses):

- RADIUS seats AccountingPlus holds (reserved, leased, open, uncertain, closing), minus ones silent for longer than `stale_seconds`
  and an uncertain seat of the same calling station (that one is replaced by the session engine);
- WireGuard peers whose last handshake, corrected for the age of the router read, is at most 180 s old (one place per peer);
- online panel clients read back within `evidence_seconds` (one place per panel client: all protocols of a client are one);
- app profiles handed out within `hold_seconds` whose WireGuard or panel connection has not appeared yet (an observed connection that
  appeared after a profile accounts for it once).

It runs inside admit, under the customer's row lock, after the session cap passed (where `RadiusPolicy._concurrency_gate` runs), so
simultaneous logins are serialised and cannot both take the last place (`test_simultaneous_logins_respect_the_multi_login_allowance`:
24 at once, cap 2, one live WireGuard peer: exactly 1 accepted). `monitor` admits and writes `concurrency.would_deny`; `enforce`
refuses with `concurrency_limit_reached` and writes `concurrency.denied`, both with the same sanitised detail the Python path writes.
A failure of the rule itself never refuses a login (fail open, as in Python). Nobody is disconnected by it: it only decides new logins.
`tests/test_native_radius_parity.py::test_multi_login_is_decided_by_both_paths_alike` replays monitor, enforce, scope changes, live
peers, panel clients and app profiles through both paths and compares every row, the concurrency audit rows included.

What the rule cannot see is the same in both paths: WireGuard and panel presence is only as fresh as the last router / panel read, and
the families a router cannot refuse (WireGuard, panel protocols) are admitted by the app and the sync, not by RADIUS.

## Packet receipt retention (schema 62)

`packet_receipts` (one row per distinct accounting packet: duplicate detection) used to grow forever: at 5,000 sessions with a 20 s
Interim, about 21.6 million rows a day. Its rows are used for duplicate detection only (and the RADIUS dashboard's 5 min / 1 h / 24 h
packet counts); usage totals, sessions, quota buckets and audit rows do not depend on them and are never deleted.

- The agent sweeps every 5 minutes (`ng.radius.native.prune_receipts`): it first moves the watermark
  `radius_native_settings.receipts_swept_before` to *now − retention − 1 h* under the exclusive side of the lock every accounting
  packet holds shared, then deletes older receipts oldest first in batches of 1,000 (index on `received_at`), throttled to 2,000
  rows/s and at most 150 s per run (an unthrottled sweep forced a checkpoint that stalled live accounting on the TEST disk).
- Both accounting paths acknowledge and ignore any packet whose event is older than the watermark: only such a packet could be a
  duplicate whose receipt is gone. Before the first sweep nothing changes. Because counters are cumulative and stale samples were
  already ignored, a late packet lost this way carries nothing the session's next packet does not carry again.
- Retention: `NG_RECEIPT_RETENTION_HOURS` in the API's environment (default 48, allowed 24-2160; the floor keeps the dashboard's
  24 h counts exact). It also bounds how late a NAS may resend accounting after an outage.
- Partitioning by time was rejected: a partitioned table's unique key must contain the partition key, so a fingerprint could exist
  once per partition and duplicate detection across partitions would be lost.
- Observe: `agent status` (rows, oldest, size, last sweep); dry run: `python -m ng.radius.agent prune-receipts --dry-run`.
  A failed or interrupted sweep leaves whole batches done and is continued by the next run.
- Disk at steady state ≈ rows/day × retention days × bytes per row (see the capacity report for the measured bytes per row).

## Install / switch / roll back (an existing server)

```sh
# after deploying the code (deploy.py applies schema 61 and installs the functions)
sudo PYTHONPATH=/home/ramin/vpnplus-nextgen/backend /home/ramin/vpnplus-nextgen/.venv/bin/python -m ng.radius.native_install check
sudo PYTHONPATH=/home/ramin/vpnplus-nextgen/backend /home/ramin/vpnplus-nextgen/.venv/bin/python -m ng.radius.native_install enable
sudo PYTHONPATH=/home/ramin/vpnplus-nextgen/backend /home/ramin/vpnplus-nextgen/.venv/bin/python -m ng.radius.native_install disable   # back
```

`enable` installs `freeradius-postgresql` if missing, creates role `freerad`, grants, writes every customer's credential row,
writes `mods-available/ng-native` and `sites-available/ng-native`, points `sites-enabled/ng` at it (the previous target is kept in
`/var/lib/vpnplus-nextgen/radius-native.previous`), runs `freeradius -C`, restarts FreeRADIUS (restoring the previous site if it
does not come back) and installs the `vpnplus-nextgen-radius-agent` unit. `disable` points the site back and restarts FreeRADIUS;
both paths write the same rows, so sessions continue across a switch in either direction.

### Rollback

1. `native_install disable`: FreeRADIUS answers through the previous site (REST/exec/embedded) again. Sessions continue: both paths
   write the same rows, and every receipt the native path wrote is recognized by the Python path.
2. Only if the code itself must go back: `deploy.py`'s rollback copy. Schema 61 is additive (four new tables, one index, schema
   `ng_radius`); code at schema 60 ignores them. If the native site were left on with older code, a password changed by that code
   would not reach `radius_credentials`; `ng_radius.authorize` then sees a reference mismatch and sends that customer to the Python
   path (never the old hash), so even that order stays correct.

Updates through `deploy/ubuntu/deploy.py`: SQL function changes install themselves (the API's migration compares the digest of
`native.sql`); the RADIUS agent restarts with the API; when files under `backend/ng/radius/freeradius/` change and the host runs the
native site, the deploy runs `native_install enable` (render, config test, FreeRADIUS restart) and says so in its plan.

A clean installation (`deploy/installer`) installs the native path by default: package `freeradius-postgresql`, role `freerad`,
module and site (`sites-available/ng-native`, with the exec site `sites-available/ng` kept as the rollback target), and the `accountingplus-radius-agent` unit; its health check runs `ng_radius.health()` as `freerad`; an upgrade re-renders the native files.

## Operation

- `python -m ng.radius.agent status`: functions installed and current, interim/lease settings the functions read, agent
  heartbeat, Disconnect queue depth, customers without a usable credential row, whether `freerad` may execute the entry points.
- `python -m ng.radius.agent reconcile`: write every missing or stale credential row now.
- `SELECT ng_radius.health()` as `freerad` (what FreeRADIUS can reach).
- The interim and lease TTL come from the API's `NG_INTERIM_SECONDS` and `NG_LEASE_TTL_SECONDS` (published to
  `radius_native_settings` at API start-up); there is no second copy to keep in step.
- An API restart does not stop RADIUS; an agent restart only delays Disconnect-Requests (queued in the database).

## Capacity tooling

`tools/native_sidecar.sh` builds an isolated database and FreeRADIUS instance (127.0.0.1:41812/41813) on a server;
`tools/radius_capacity.py` drives it over real UDP (signed PAP and MS-CHAPv2 Access-Requests, Accounting Start/Interim/Stop,
retransmission) with controlled admission, 20 s Interims, five-minute holds, host and PostgreSQL sampling, and verifies every
acknowledged packet against the database afterwards. See `docs/radius/CAPACITY-NATIVE-2026-12-09.md` for the measured results.

## Router registration, connection log and authentication methods (v0.2.3, BUG-002)

First real router test after the native switch (2026-12-12): every Classic VPN login through SRV-008-A (203.0.113.246) failed with "wrong
username or password". FreeRADIUS logged `Ignoring request ... from unknown client 203.0.113.246` for every attempt: the router was saved in
AccountingPlus (IBSng import, then the Owner's own secret and status) but had never been added to FreeRADIUS's client list, which the clean-start
reset had emptied. FreeRADIUS answers an unknown client with silence, the router times out and the VPN client reports a credential error. The
native data path itself was not involved; the RAS page said "FreeRADIUS matches AccountingPlus" because a record that was never chosen for
activation did not count.

- **An Owner's save reaches FreeRADIUS by itself.** Creating an active classic router (with "Register it in FreeRADIUS when saving", on by
  default), changing a registered or active router (secret, address, name, status) and deleting one ask the root agent to apply the change at once
  (`RadiusSync.auto_activate`: the same selection, plan, staged bundle, validation, backup and rollback as the review dialog). A change by another
  administrator still waits for the Owner. If the agent is busy for more than 20 s, or a record cannot be activated, the save succeeds and the record
  stays pending with the reason.
- **An active router FreeRADIUS does not hold is never "in sync"**: the RAS summary shows `active_not_registered` and the record says "Not in
  FreeRADIUS: its logins are ignored".
- **Customer connection log.** Customer Details > Connection attempts lists the newest 50 RADIUS decisions for the customer (accepted, rejected,
  accepted but never started), with a translated reason, the method and the router. Both paths write the router's record name (or the packet's
  address when no record has it) into `radius.accept` / `radius.reject` details, and a refusal by a disabled or unregistered router is attached
  to the customer when the user name exists. Requests FreeRADIUS drops before AccountingPlus sees them (unknown client, wrong shared secret:
  `invalid Message-Authenticator`) cannot be tied to a customer; they appear in `/var/log/freeradius/radius.log` with the source address.
  Schema 63 adds an index on `audit_events (target_id, created_at)` for this page.
- **Methods.** PAP, MS-CHAPv2 and EAP-MSCHAPv2 are verified against the NT hash. CHAP and MS-CHAPv1 need the clear password or the LM hash,
  which are never stored (neither path ever supported them): they are refused with the reason `auth_method_unsupported` instead of
  `bad_credentials`.
