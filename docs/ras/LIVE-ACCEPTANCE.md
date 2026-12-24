# Live acceptance of the Sanaei work: what needs two real machines

Release line: v0.1.9 plus the Sanaei series (schema 60). Written 2026-12-08 at the Owner's direction.

**Status: every test below is BLOCKED.** No disposable server is available, and none of these tests may run on an existing machine (Tad, Proxy, OUT, an active Sanaei panel, customer VPN infrastructure, the AccountingPlus TEST server). A test is only marked PASS with the evidence listed for it, from a run on the two machines below. Until then the features named here are *implemented, tested against fakes and a real shell, awaiting live verification*, and the Owner's switch for bulk changes to real panels (Sanaei page, Bulk section) stays **Off**.

## Where the tests run

Not on the TEST server. They run from a **disposable AccountingPlus instance on the Owner's Mac** (SQLite, its own secret store, started from the release clone). It reaches the two machines over the internet with the system `ssh` and the panel's HTTPS API. This keeps the 8,341 original customers, the TEST database and every real panel out of the test, and means the firewall rule on the machines names the Mac's public IP, not the TEST server.

## Minimum resources: two temporary Ubuntu 24.04 machines

| | Machine A (source) | Machine B (target) |
|---|---|---|
| Image | Ubuntu 24.04 LTS, clean | Ubuntu 24.04 LTS, clean |
| Size | 2 vCPU, 2 GB RAM, 20 GB disk | 2 vCPU, 2 GB RAM, 20 GB disk |
| Address | one public IPv4 | one public IPv4 |
| Logins | key-only SSH. User `acctest` (not root) with passwordless sudo, user `nosudo` (no sudo), user `pwsudo` (sudo asks a password; created for L3 only) | key-only SSH as `root`; user `acctest` as on A |
| Inbound | TCP 22 and the panel port (2053) from the Mac's public IP only; 80/443 for certificate issuance (L1, L4 TLS parts only); proxy ports 443 and 8443 from the Owner's test phone or anywhere | same |
| Outbound | the internet (GitHub releases, apt, Let's Encrypt) | same |
| DNS | one hostname per machine pointing at it, only for the TLS/Trojan parts | same |
| Life | a day, then deleted | a day, then deleted |

Needed from the Owner, and only after the Owner confirms in writing that both machines are disposable: the addresses, the key files (mode 0600 under `~/.config/vpnplus-nextgen/`, suggested `sanaei-live-a.key` and `sanaei-live-b.key`), and the host-key fingerprints noted out of band. No paid infrastructure is created, no existing VM allocation or provider firewall is touched by me; the Owner creates the machines and their firewall rules.

Needed to run L11 and L12: permission to power off, or firewall off from the inside, **machine A only**.

## Owner's rules for using real servers (2026-12-08)

* Existing authorized servers may be inspected (read-only) and used for NON-destructive migration verification with disposable test clients (names `zz-mig-*`, a test group, the AccountingPlus marker). Nothing is assumed to be disposable. No real customer is interrupted, disconnected, bulk-deleted or moved to simulate anything.
* Before a server is used: its role, its registered clients and its active traffic are read first (inventory). A server with online users or recent traffic is not a test machine.
* A migration starts with the preview (per-user compatibility verdicts), copies to the destination, verifies it, and keeps the source records until the destination is verified (`remove_source` off). Removing from the source is a separate, confirmed step.
* Everything destructive, every shutdown and every offline-source test (L8, L10, L11, L12, L13 below, the outside removal and the firewall tests) runs ONLY on a separate disposable machine, never on an existing server. L11's "source offline" is that machine, not a customer's.
* Any destructive operation on real-customer resources needs its own explicit authorization.

## The acceptance tests

| ID | Test | Needs | Pass means (evidence) | Status |
|---|---|---|---|---|
| L1 | One-Click install on A as `acctest` through sudo | A | Preflight shows `elevation=sudo`; install finishes and verifies; no root login used; `/etc/sudoers*` and `sshd_config` byte-identical before and after; `acctest` still cannot log in as root | BLOCKED |
| L2 | Install as `nosudo` | A | Preview shows the `sudo_not_permitted` blocker naming the requirement; nothing written to the machine (no `/var/lib/acctplus-sanaei`) | BLOCKED |
| L3 | Install as `pwsudo` | A | Blocker `sudo_password_required`; no prompt, no hang; nothing written | BLOCKED |
| L4 | One-Click install on B as `root` | B | Same result as before this release; verified | BLOCKED |
| L5 | Real Ubuntu `sudo` messages | A | The real text for each refusal is captured and `privilege.classify` and the probe give the same code for every one | BLOCKED |
| L6 | A changed SSH host key is refused | A | After rotating A's host key, every operation refuses; the key is not trusted; the message is not `client_identity_changed` | BLOCKED |
| L7 | Real 3x-ui client lifecycle | A | 50 customers placed, read back, limits and expiry changed; `uuid` and `subId` read back identical; `client_identity_changed` does not occur on the panel version installed (record the version) | BLOCKED |
| L8 | Bulk delete with panel contact | A, switch On | 200 placements deleted; the 200 clients are gone from the panel, no other client touched; customers remain; switch turned Off afterwards | BLOCKED |
| L9 | Migration A to B | A, B, switch On | 200 users incl. a uuid conflict, an unsupported protocol and a duplicate: identities identical on B (uuid, password, subId), subscription links answer on B, conflicts named, the source client removed only after B's was verified, usage not counted twice | BLOCKED |
| L10 | Interrupted migration | A, B, switch On | Cancel mid-run, then Retry: no user done twice, none lost, final counts add up | BLOCKED |
| L11 | Recovery with the source down | A, B, switch On | Back up A, power A off, restore onto B from the backup alone: identities identical, the restore log shows no connection to A, the report lists what is not recoverable and does not claim completeness | BLOCKED |
| L12 | Remove an unreachable server | A off | Local removal succeeds, archive made, no stale routes, mappings or retry loops, customers kept | BLOCKED |
| L13 | Remove a reachable server with remote removal ticked | B | Only what AccountingPlus installed is removed; the machine stays reachable; nothing else touched | BLOCKED |
| L14 | Capability reuse | A | One authorization serves every later operation without a prompt; a changed host key or address ends it | BLOCKED |
| L15 | Daily backup on a real panel | A | Two runs within a day give one backup; the next day an incremental; verify passes; a flipped byte in the stored body is refused | BLOCKED |
| L16 | Sealed at rest on the real instance | the Mac instance | The files in its secret store hold no uuid, password or subscription id in readable form | BLOCKED |

Each result is recorded as PASS or FAIL with its evidence; a test that could not run stays BLOCKED. L1 to L6 and L12 to L16 change only the two machines. L8 to L11 write to panel A and B and need the Owner's switch for bulk changes on; the Owner turns it on for the run and off after it.

## What is already proven without these machines

Against in-process fakes and a real shell (no real sshd, sudoers or 3x-ui): the sudo wrapper and the probe (17 tests in a real `/bin/sh`), capability grants, server removal and its archive (sealed), bulk selection across pages, delete, migration with identity checks, conflicts, retry, backups (sealed, versioned, incremental, daily, retention), recovery from a backup, the live switch, on SQLite and PostgreSQL 16, and the browser screens at five widths in two directions.

## Added tests for the 2026-12-08 work (all BLOCKED until the named machines exist)

| ID | Test | Needs | Pass means |
|---|---|---|---|
| N1 | Open Panel on a real 3x-ui | the dedicated gateway host (DNS, certificate, reverse-proxy rule, `NG_GATEWAY_BASE_URL`) and a disposable panel | login, inbound list, add/edit a client and settings work through the link on a Mac and on a phone on mobile data; the Owner's AccountingPlus token never reaches the panel; an expired or closed link opens nothing (G1-G6 in `MANAGEMENT-GATEWAY.md`) |
| N2 | Panel removed outside AccountingPlus | a disposable machine | after `x-ui uninstall` and a connection test the Servers page says "Removed outside AccountingPlus", the panel's health says so, and installing again runs the installer (not the reuse path) |
| N3 | Panel follows its server's tunnels | a disposable source + exit pair, the switch On | adding, disabling and moving a tunnel changes the panel's list; the traffic follows by the failover pass; with no usable tunnel nothing goes direct |
| N4 | Reverse-proxied panel and a panel on loopback only | a disposable machine | `x-ui setting -listenIP 127.0.0.1` keeps the gateway working and closes `:2053` to the Internet |
| N5 | Traffic through each protocol after an install with and without a tunnel | a disposable machine and a client | bytes both ways per protocol (TCP, and Shadowsocks UDP), direct and through a tunnel, exit address as expected |
