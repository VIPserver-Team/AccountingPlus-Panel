# Delegated administration of servers and panels (B31/B32, schema 57)

Owner decision 2026-11-30: ISP-scoped administrators may operate the servers that belong to their ISP, through per-ISP assignment.

## Permissions (explicit grants only)
`servers.read`, `servers.create`, `servers.edit`, `servers.operate`, `servers.delete`. There is no broad `servers.write` and no role carries them: the Owner and GOD administrators pass everything, everyone else needs the exact grant. The older `ras.read` keeps reading every server, panel and tunnel **only for an administrator with no ISP limit** (a global operator). An ISP-limited administrator who holds `ras.read` (for example an imported IBSng administrator: their RAS access is about NAS devices) gets no server data through it; they need `servers.read` and an assignment like everyone else.

| Permission | What it opens (inside the administrator's scope) |
|---|---|
| `servers.read` | the Servers, Sanaei / Shahan panel and Tunnels lists and details of assigned servers; panel assignments |
| `servers.create` | register a tunnel server (password or key login) and add or probe a panel; the new server is assigned to the creator's ISP in the same transaction |
| `servers.edit` | rename and change a server or panel record, change its credentials or address (re-tested), create a tunnel record between two assigned servers, rename a tunnel and change its preferences |
| `servers.operate` | test a server's connection, test and synchronise a panel, compare a panel with the desired state (drift), list a panel's users, check a tunnel's path |
| `servers.delete` | remove a server or a panel record (never part of edit) |

## Scope: per-ISP assignment
`server_assignments(kind, target_id, reseller_id)`, `kind` = `server` (tunnel server) or `panel` (Sanaei / Shahan). An administrator with an ISP limit may use a server only while it is assigned to an ISP inside their scope (their ISP and its descendants). A server with no assignment is the Owner's alone. An administrator with no ISP limit (a global operator) needs only the permission. A tunnel needs BOTH of its ends. The Owner sets assignments:

* `GET /api/servers/assignments` every server and panel with its ISPs (Owner only)
* `PUT /api/servers/{kind}/{id}/isps` body `{"reseller_ids": [...]}` replaces the set; an empty list takes it back to the Owner alone; audited as `server.assignment`
* `GET /api/servers/access` what the calling administrator may do: `permissions`, `owner`, `scope` (`all` | `assigned`), `read_all` (the older global read), and the assigned `servers` / `panels`

## Refusals say which one it is (B32)
HTTP 403 with `detail`: `permission` (not granted), `server_not_assigned` (not this administrator's server), `owner_only` (an Owner-only operation). The existing `write_not_approved` is unchanged: the Owner's per-server write approval still applies to everyone, so a delegated administrator can act on a server only after the Owner approved writes to it. There is no global remote-operations switch any more (removed in v0.2.1, 2026-12-11): `/api/remote`, `NG_RAS_REMOTE`, `NG_WG_REMOTE` and `remote_not_authorized` are gone. The permission, the server assignment and the per-server write approval decide, and the API enforces them on every request.

## What stays the Owner's whatever is granted
Approving or revoking write access to a server, installing software on a server or a panel, revealing stored credentials, every routing and inbound change (default routes, inbound routes, creating, switching or deleting inbounds, assignment limits), bringing a tunnel up, down or away (apply, remove, replace the exit, cleanup, decommission), the API canary, logging in with this host's own SSH identity (the older registration form and `auth_kind=agent`), and wiping everything. These change shared infrastructure.

## Guards for delegated administrators
They may point the API only at public Internet hosts: loopback, private, link-local, multicast and reserved addresses, and names that resolve to them, are refused with `target_protected` (registering, probing, changing a server's address, adding or probing a panel, changing a panel's address). This stops the API host from being used to probe its own network.

## Operations
Schema 57 adds one empty table. Nothing is assigned by the migration: after deploying, the Owner assigns each server and panel to the ISPs that may use it. Until then delegated administrators see nothing and nothing changed for the Owner.
Tests: `tests/test_server_delegation.py` (10).

## The older ras.read is no way round the assignment (audit, 2026-11-30)
Every path that `ras.read` used to open was checked:

| Path | Now |
|---|---|
| `GET /api/tunnels/servers`, `/api/tunnels`, `/api/tunnels/{id}`, `/{id}/preview` | `servers.read` + assignment; `ras.read` alone reads all only without an ISP limit |
| `GET /api/ras` (device list) | NAS devices keep `ras.read` and the NAS scope; panels follow the assignment; WireGuard rows only with `wireguard.read` for an ISP-limited administrator |
| panel detail, assignments, routes, route preview, client shape, per-customer sync and read-back, delete plan, update, test, sync, drift, panel users | all check the panel's assignment (and, for operate, edit and delete, the SSH server it is reached through) |
| assigning a customer to a panel | the panel must be assigned to the administrator's scope (customers.edit is still required) |
| `GET /api/jobs`, `/api/jobs/{id}` | a job is shown only for a server, panel or tunnel the administrator may see; cleanup and unknown targets are the Owner's and unlimited readers' |
| `GET /api/tunnels/engines` | `servers.read` or an unlimited `ras.read` |
| dashboard shortcuts to Sanaei and Tunnels | `servers.read`, or `ras.read` without an ISP limit |
| install previews for a server | the server must be visible to the administrator |
The Owner, GOD administrators and administrators with no ISP limit keep what they had.

## Dependencies are checked when the Admin assigns
A panel reached through an SSH server uses that server's stored login, so operating, editing or deleting such a panel needs the server assigned too. `PUT /api/servers/{kind}/{id}/isps` therefore checks what the change would leave unusable and, when something would break, changes nothing and answers `applied: false` with `conflicts` (`panel_uses_server`, `tunnel_uses_server`, `panel_needs_server`, each with the ISPs affected); the same request with `"confirm": true` applies it anyway. The answer of a successful change is `applied: true`.
