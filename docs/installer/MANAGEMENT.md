# Post-install administration

Run `sudo accountingplus` for the 16-option menu. The CLI is root-only and uses a host-wide lock to prevent concurrent administrative changes. It never prints the Owner password or database credential.

| Command | Operation |
| --- | --- |
| `accountingplus status` | Installation state, URL, commit, service status |
| `accountingplus url` | Exact configured public URL |
| `accountingplus start`, `stop`, `restart` | Manage only AccountingPlus API, dedicated FreeRADIUS, nginx |
| `accountingplus domain` | Change HTTP domain/IP; preserve data and credentials |
| `accountingplus port` | Change selected web port with syntax/health validation and nginx rollback |
| `accountingplus ssl` | Enable HTTPS with contact email/ACME terms |
| `accountingplus ssl --domain NEWDOMAIN` | Obtain new certificate before completing an HTTPS domain change |
| `accountingplus renew` | Rehearse renewal and the nginx deploy hook, renew a due certificate, verify HTTPS |
| `accountingplus password` | Hidden Owner password reset using existing Argon2 implementation; invalidate Owner sessions |
| `accountingplus backup` | Quiesced database/configuration/secret backup, verified before return |
| `accountingplus restore` | Confirm explicit replacement from a verified compatible local backup |
| `accountingplus upgrade --archive PATH --sha256 TRUSTED_DIGEST` | Install explicitly approved candidate after backup/rehearsal |
| `accountingplus logs` | Recent API journal (root terminal only) |
| `accountingplus health` | Database, services, API, public TLS/HTTP, frontend and assets |
| `accountingplus version` | Full installed application commit |
| `accountingplus recover [--defer-ssl]` | Finish post-Owner interrupted installation, verifying existing Owner login |

A web change writes the new nginx configuration atomically, runs `nginx -t`, reloads, and checks the actual application through the chosen hostname/port before saving metadata. A failure restores the previous nginx configuration. It does not rotate secrets, recreate users, modify DNS, or open firewall ports. An HTTPS domain change uses `ssl --domain` to obtain the new certificate first. DNS must already be configured by the operator.

Root journal access may display application log content. Treat logs as private operational data; do not paste full logs publicly. The installer suppresses subprocess input/output that could contain credentials. Detailed package/ACME diagnostics remain in the host's protected operational logs.
