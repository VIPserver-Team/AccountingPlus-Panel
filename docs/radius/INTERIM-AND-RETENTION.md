# Accounting Interim and receipt retention: what each setting costs and what it changes

Two settings, both in the API unit's environment (the API publishes them to the native functions at start-up):

- `NG_INTERIM_SECONDS`: the `Acct-Interim-Interval` every Access-Accept carries. Default **60** (since 2026-12-10; was 120).
  Allowed 20–3600. The development server runs 20 for stress tests.
- `NG_RECEIPT_RETENTION_HOURS`: how long a packet receipt (duplicate detection) is kept. Default **48**. Allowed 24–2160.

## Interim: load and accuracy

Measured on the installed stack (2026-12-10, Xeon E5-2620 6 vCPU, PostgreSQL 16, 5,000 sessions at 20 s: 250 Interims/s,
PostgreSQL 1.6 cores, FreeRADIUS 0.23 core, Interim p50/p99 11/67 ms). Database work is per packet, so it scales with the packet rate:

| Interim | Interims/s per 1,000 sessions | per 5,000 sessions | PostgreSQL CPU at 5,000 (from the 20 s measurement) | receipts/day at 5,000 |
|---|---|---|---|---|
| 20 s | 50 | 250 | ~1.6 cores (measured) | 21.6 M |
| 60 s | 16.7 | 83 | ~0.55 core | 7.2 M |
| 300 s | 3.3 | 17 | ~0.11 core | 1.4 M |

What the interval does NOT change:

- **Expiry** (absolute, relative, monthly) and **remaining online time**: the Access-Accept carries `Session-Timeout`; the router ends
  the session on time whatever the Interim.
- **Multi-Login, session caps, ISP online caps**: decided at login from the database.
- **Exactness of totals**: every Interim carries the router's cumulative counters, so nothing is lost or counted twice whatever the
  interval; the Stop closes the session with the final figure.

What it DOES change:

- **Traffic-quota overshoot**: a customer is found over quota at the next Interim, then disconnected (agent wakes within 5 s). The
  overshoot is at most one interval of the customer's throughput: at 50 Mbit/s, 20 s ≈ 125 MB, 60 s ≈ 375 MB, 300 s ≈ 1.9 GB.
- **Online Users freshness** (bytes and the "silent" marker) and the dashboard's packet counts.
- **Stale-seat detection**: a session silent for longer than Multi-Login's `stale_seconds` (600 s) stops counting for the rule. Keep
  `stale_seconds` at least twice the Interim (at 300 s Interim, 600 s is the minimum).

RFC 2869 asks routers not to accept intervals below 60 s; RouterOS honours shorter ones (the development server proves 20 s), other
NAS types may clamp to 60.

**Recommendation**: 60 s for normal deployments (quota overshoot of one minute, ~0.55 core at 5,000 sessions on old hardware).
300 s only for large fleets without tight traffic quotas. 20 s only for stress tests.

## Receipt retention

A receipt is 296 bytes on disk including its indexes (measured). Rows kept = receipts/day × retention days:

| sessions / Interim | 48 h | 7 days |
|---|---|---|
| 1,000 / 20 s | 2.6 GB | 8.9 GB |
| 1,000 / 60 s | 0.9 GB | 3.0 GB |
| 5,000 / 20 s | 12.8 GB | 44.8 GB |
| 5,000 / 60 s | 4.3 GB | 14.9 GB |
| 5,000 / 300 s | 0.9 GB | 3.0 GB |

How a late packet is treated (tests: `tests/test_native_radius_retention.py`, `tests/test_native_radius_parity.py`):

- A retransmission whose receipt still exists is a duplicate: acknowledged, not applied (idempotent).
- The sweep first moves the watermark `receipts_swept_before` (now − retention − 1 h) under the exclusive accounting lock, then
  deletes older receipts in throttled batches (1,000 rows, 2,000 rows/s, 150 s per run, every 5 minutes). An event OLDER than the
  watermark is acknowledged and ignored by both paths: it can no longer be told from a duplicate, so it is never applied twice.
- So a router that replays accounting after an outage longer than the retention loses only that replay's increments (its next live
  Interim carries the cumulative counters again, so the session total is still exact; only quota buckets of the missed days would
  differ). 48 h covers a weekend outage; 7 days covers a long one at 3.5× the disk.

The throttled sweep was qualified beside 2,000 live sessions (1.68 M rows deleted, 0 failed packets, exact reconciliation); the
unthrottled one stalled live accounting during the forced checkpoint and was rejected (docs/radius/CAPACITY-NATIVE-2026-12-09.md).

**Recommendation**: 48 h (default). Choose 7 days only when routers can be cut off from the server for more than two days and the
disk table above fits.
