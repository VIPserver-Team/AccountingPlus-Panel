# Backup, upgrade and recovery

## Local disaster-recovery backups

`sudo accountingplus backup` stops the API, dedicated FreeRADIUS and any active installer-managed Telegram services, makes a PostgreSQL custom-format dump, checks its table of contents, and creates a configuration/secret/TLS archive with checksums. Previously active services are resumed. The CLI disaster-recovery bundle is root-only and unencrypted, and includes the keys needed for restore. The application also provides encrypted panel backups.

Backups live under `/var/lib/accountingplus-installer/backups/TIMESTAMP`, mode 0700; dump and metadata mode 0600. They contain private credentials and customer data, so **do not publish, commit or put them beside release artifacts**. Keep an encrypted off-host copy through the Owner's approved backup procedure. Local checksums are corruption detection, not a replacement for trusted backup custody. Backups are for the same installation/host identity; cross-host restoration and UID remapping require a separate rehearsal.

`sudo accountingplus restore` validates dump/checksums and every configuration archive path before any database changes. It requires explicit `YES`, retains a fresh pre-restore backup, restores into a new disposable database, keeps the former active database under a unique retained name, activates the matching retained application version, restores configuration/secrets, and verifies services/HTTP. It does not silently drop the old database. Free disk space must accommodate both databases and backups. Do not delete retained data until the Owner validates the result.

A restore may revert data created after the selected backup. That is why explicit approval is required. If validation fails, services may remain stopped: use the retained database and the pre-restore backup; never guess that older binaries can open a newer schema. The dedicated runtime role has CREATEDB solely to support the existing panel’s disposable-database restore/import workflows; it has neither superuser nor role-creation privileges.

## Approved upgrade

Receive the candidate and its independently approved SHA-256. `sudo accountingplus upgrade --archive /path/candidate.tar.gz --sha256 TRUSTED_DIGEST` checks inventory, hashes, free space, OS compatibility and schema direction. It asks for final local upgrade confirmation. Schema changes also require `--ack-migration OLD:NEW`, acknowledging possible irreversibility.

For installations made with the pre-55 installer, verify the new archive against the approved SHA-256, extract it into a private directory and invoke its updated management command to run the upgrade:

```sh
sudo python3 /path/to/verified-candidate/deploy/installer/accountingplus.py upgrade \
  --archive /path/to/candidate.tar.gz --sha256 TRUSTED_DIGEST --ack-migration 54:55
```

This provisions the opt-in WireGuard and Telegram units while upgrading the existing installation. Subsequent upgrades can use the updated installed CLI. The command manages installations made with this installer. A deployment made using a different provisioner requires its own migration procedure.

The CLI creates a verified backup, installs the committed application into a separate release directory, checks its Python dependencies, restores the backup into a disposable local database and rehearses the candidate migrations there. It then stops writers and takes a second verified backup at cutover, capturing writes made during staging and rehearsal. The CLI migrates the application database, atomically changes `current` and verifies services, schema and frontend. Use the final backup path printed by the upgrade to recover the pre-migration state.

No upgrade follows an arbitrary branch head. The standalone management CLI and the installed-site deployment gate have distinct layouts.

A failed live migration/activation stops API/FreeRADIUS and retains all data, code and backups. It does **not** automatically switch old code onto a changed schema or overwrite newer customer data. Review the failure privately, then choose an explicit restore through `accountingplus restore`; it activates the release matching that backup. This is a data rollback and requires the operator's confirmation, even if the initial upgrade had been approved.

## Interrupted fresh installation

The root-only journal `/var/lib/accountingplus-install-attempt.json` records attempts. `/var/lib/accountingplus-installer/installation.json` records completed milestones without the password. A rerun refuses existing state instead of wiping it.

If the Owner milestone was completed and only SSL/final validation failed, invoke the already installed `sudo accountingplus recover` after fixing DNS/network; `--defer-ssl` explicitly chooses HTTP. It verifies the existing Owner password before marking ready. If the command wrapper was not yet installed, use `sudo python3 /opt/accountingplus/current/deploy/installer/accountingplus.py recover`.

Earlier package/database/backend failures preserve partial resources and do not offer destructive automatic cleanup. Inspect the milestone, package logs, `systemctl status`, and protected PostgreSQL logs. Keep the journal/configuration. In a disposable lab, re-provision the disposable VM from its clean snapshot to retry. On a real host, an administrator must review the specific incomplete stage; do not remove database directories or create a second Owner to force a rerun. No uninstall/data-wipe command is provided.

## Domain/port changes

The management tool never modifies customer data or credentials. It validates the proposed nginx configuration and real HTTP/TLS health; failure restores the former site. DNS and upstream firewall changes are the Owner's responsibility. Backup and upgrade operations preserve application secrets and customer identifiers.
