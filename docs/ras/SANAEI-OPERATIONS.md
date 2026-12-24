# Sanaei / 3x-ui operations: removal, privileges, capabilities, bulk migration, backups and recovery

Release line: v0.1.9 (`435e71338e6f34fc43e931fb754ff4dcf5ac8d15`, schema 59) plus the Sanaei series, schema **60**.
Scope: the private TEST platform. Nothing here changes FreeRADIUS, NAS secrets, MikroTik routers, IBSng, the ledger, Wallet Writes or Auto-Charge.

## 1. Removing a Sanaei server from AccountingPlus (Owner)

Two different things are kept apart on purpose:

| | Local removal (default) | Remote removal (opt-in, a checkbox) |
|---|---|---|
| What it does | forgets the server/panel inside AccountingPlus | also removes what AccountingPlus installed on that machine, through the existing decommission flow |
| Needs the server to answer | **No** | Yes. A failure is reported; it never blocks the local removal |
| Touches the remote machine | **Never** | Only what AccountingPlus installed, never anything else |

Local removal, in this order, each step idempotent and shown in the result:

1. **check** the Owner role and the typed name;
2. **archive**: one archive, sealed with AES-GCM (key derived from the platform backup key) before it reaches the secret store; without that key no removal starts, so nothing is ever archived in plaintext (server and panel records, their saved logins, placements, routes, tunnels without tokens, setup/domain rows, the groups pinned to the panel). It is named only by the audit event `server.detach`, never printed, never in a URL; the Owner can download it with the Owner-only archive route;
3. **placements**: the customers' placements, routes and per-inbound routes on that panel are released; groups pinned to it are unpinned; routes of other panels that ran through its tunnels are cleared. No customer account, credential, balance or usage is deleted from the central database;
4. **remote** (only when the box is ticked);
5. **records**: the server/panel rows, tunnels that only existed for it, delegated-access rows; scheduled work for it is stopped (running jobs of that server are marked interrupted, so nothing retries against a removed server).

Re-running the same removal after a partial failure finishes it. The dialog shows the exact name and the scope, enables **Remove** only when the exact name is typed, and asks nothing else (no extra password, no second dialog). The backend still checks the Owner role, writes the audit event, and the confirmation never authorizes more than the scope shown.

## 2. SSH users, root and sudo

AccountingPlus does **not** require the SSH user `root`.

* `root` works as before.
* A non-root user works when it can run `sudo -n` (non-interactive) for the commands the install needs. Each command is wrapped as `sudo -n -- sh -c '<command>'`; the password is never sent to sudo.
* Key authentication, password authentication and the agent are all supported; the SSH host key stays pinned and is never auto-trusted.
* The server check records what it found: `elevation = root | sudo | none` and, when `none`, the reason: `sudo_password_required`, `sudo_not_permitted`, `sudo_not_installed` or `sudo_failed`.
* The install preview shows a blocker naming the exact missing capability and the corrective requirement (for example "user `deploy` needs passwordless sudo for the install commands"). AccountingPlus never edits sudoers and never turns an SSH security setting off. The connection test itself runs without elevation, so a user that cannot sudo can still be tested and the problem is explained instead of failing on the first command.

Minimum sudoers rule for a dedicated install user (written by the server's administrator, not by AccountingPlus):

```
deploy ALL=(root) NOPASSWD: ALL        # simplest; narrow it to the installer's commands if policy requires
```

## 3. Per-server capabilities

A grant is stored on the registered server and scoped to it: `read_status`, `sync_clients`, `manage_clients`, `move_clients`, `manage_inbounds`, `install_components`, `backup_restore`. The destructive `remove_server_record` is never part of a grant; it always takes the typed name.

* Given once, with the connection proof, by ticking "Allow routine Sanaei management of this server".
* Reused by every later operation on that server; operations that lack a capability explain which one instead of asking again.
* Lost when the *machine* changes (host, port or pinned host key). Kept when only the user or the credential changes on the same machine.
* Servers approved before this release keep exactly what that approval meant: every routine capability.
* It grants no operating-system privilege and bypasses nothing: not the host-key pin, not RBAC.

## 4. Bulk management and server-to-server migration

* The list is paged on the server (25/50/100/200 per page) and filtered (username, protocol, state). **Select all on this page**, **Select all N matching** (across pages, by filter and the count shown), **Clear**, an exact selected count. If the matching set changed since the Owner saw it, the action is refused (`selection_changed`).
* Every action starts with a **preview** (a persisted job): counts and every conflict named, nothing changed. **Run** works in chunks of 25 with live progress and per-user results; **Retry** redoes only what failed or conflicted; **Cancel** stops after the current chunk. Closing the dialog does not stop the job.
* **Migration** keeps each client's identity (uuid, password, auth, subscription id), protocol/inbound mapping, expiry, enabled state and customer association, and reduces the target limit to what is left of the quota. Usage stays central: the target placement starts its panel counters at 0, so nothing is counted twice and nothing is billed twice.
* The source client is removed **only after** the target client was created, read back and its identity verified, and only when "Remove from this panel once verified" is on. A source that cannot be reached is never touched.
* Named conflicts: identity already present on the target, same username owned by something else (`remote_ownership_mismatch`), unsupported protocol, no compatible inbound, missing client on the source, customer missing, duplicates.
* **Switch for real panels.** Bulk delete from a panel, migration and restore write to real panels, so they are refused (`live_operations_not_enabled`, Run disabled in the dialog) until the Owner switches *Bulk changes to real panels* on in the Bulk or Backups section. It ships Off, is Owner-only and audited (`sanaei.live.switch`). Previews, backups and "Forget locally only" always work. The live acceptance tests that qualify these actions are listed in `docs/ras/LIVE-ACCEPTANCE.md`; all are BLOCKED until two disposable machines exist.
* **Bulk delete** removes the client from the panel and the placement, or only the placement with "Forget locally only".

## 5. Daily backups and disaster recovery

* One versioned (format 1) snapshot per panel per day, **sealed with AES-GCM** (key derived from the platform backup key, the same key that opens the platform's own backups) before it is written to the secret store, with a sha256 index over the stored bytes. A flipped bit is caught by the authentication tag even when the index is recomputed. Without the key no backup is written (the job reports `backup_key_unavailable`), and a backup is unreadable without it: keep a copy of the platform backup key off the server. `verify` shows an `encrypted` check; a body written before sealing existed stays readable and is shown as plaintext. It holds the inbound definitions, the managed clients' identities, the AccountingPlus placements and the server/domain records **without any credential**. Nothing secret appears in logs, audit events, job results or URLs.
* **Full weekly, incremental in between** (changed clients/placements only; the usage map is always complete). The scheduler (`sanaei_backup`, once a day, ops lock) skips a panel backed up in the last 20 hours, so two runs never duplicate a day.
* **Retention**: the only automatic deletion is a failed or an empty backup record older than 3 days (a `detach` backup and a backup that a later one builds on are never touched). A successful backup is never deleted automatically: the Owner deletes it by hand on the Backups page (one record, a selection, or "clear all failed / empty"), behind the Owner's password and a typed phrase, with a warning when it is the newest recovery point of a panel. Deleting removes the stored file and its record together and never touches a panel, a customer or a database backup.
* Where they live: the encrypted bodies are secret-store entries and the index is the `sanaei_backups` table, so the platform's own backup (database + secret store) carries them too. They complement that backup; they do not replace it.
* **Verify** checks the hash, the format, the incremental chain, the identities and the inbounds, and prints what is recoverable.
* **Recovery without the old server**: *Backups -> Restore* picks a backup and a target panel and runs the same preview/run/retry engine, reading only the backup. The old panel is never contacted.
* Not inside a backup, and reported as such by every verify and restore (never claimed as recovered): the panel administrator login, the SSH credential of the server, subscription links until the next sync, the panel traffic counters of the old clients, the Xray template and routing rules of the old panel, per-customer routes.

## 6. `client_identity_changed`

Raised after AccountingPlus updates a client and the read-back shows a different `uuid`, `password`, `auth`, `subId` or ownership mark. It is an **application-side** comparison of what the panel returned with what was sent, not an SSH or host-key error. The comparison is normalised (an empty value versus an absent one, and the letter case of a uuid, are not changes), the message names the changed fields, and the screen explains the next step (sync that customer again and check the panel version). Genuine protection is unchanged: the client is not silently accepted and no SSH host key is ever auto-trusted.

## Limits of this release

* Verified against in-process fakes of the 3x-ui endpoints the adapter uses, the real application code, and (for sudo) a real shell; **not** against a live 3x-ui panel, a real sshd or a real non-root server (none is available). Those tests are BLOCKED, see `docs/ras/LIVE-ACCEPTANCE.md`.
* Per-customer routes are not carried by a migration (listed in "not inside a backup").
* A restore needs a target panel with a compatible inbound for each protocol; otherwise the user is reported as a conflict, not created.
