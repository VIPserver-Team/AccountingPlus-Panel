# Sanaei (3x-ui) installation from two sources

The installation dialog (Servers → Install Sanaei / One-Click) offers two sources. Both install the same pinned release
(**3x-ui v3.9.0**, official project https://github.com/MHSanaei/3x-ui) with the same post-install steps (panel login set by
AccountingPlus, service restart, a real panel login, Xray check, state marker, panel registration with the login kept only in the
secret store), so the result is the same panel.

| | A. AccountingPlus local copy (default when present) | B. Official GitHub installer |
|---|---|---|
| Where the files come from | `/var/lib/vpnplus-nextgen/mirror/sanaei/3.9.0/` on the AccountingPlus server | GitHub, downloaded by the target server |
| How they reach the target | sent over the SSH connection the installer already uses (no URL, nothing published on the web) | `install.sh` at commit `3cd4bf50…`, SHA-256 `18616fe2…`, then the release archive |
| Integrity | archive SHA-256 pinned in `ng/ras/sanaei_mirror.py`, checked on AccountingPlus before sending AND on the target (`sha256sum -c`) before extraction | installer SHA-256 pinned; the installer checks the archive against the release's `.sha256` |
| Needs GitHub | no (the target never contacts GitHub) | yes, from the target; `github_unreachable` is reported when it is blocked |
| Architectures | amd64, arm64 | everything upstream publishes |

The release archive contains the panel binary, Xray, `x-ui.sh` (identical to the tag's file) and the systemd unit, so the local
install needs nothing else. Upstream licences: 3x-ui GPL-3.0 (LICENSE kept beside the archives), Xray-core MPL-2.0; the archives are
redistributed unmodified.

## Getting the local copy onto AccountingPlus

- In the panel: the install dialog shows "This server has no verified local copy" with **Download it to AccountingPlus now** (Owner
  only; a background job downloads from the official release and keeps only files whose SHA-256 matches the pin).
- On the command line (the API's user): `python -m ng.ras.sanaei_mirror fetch` / `status`.
- Offline server: `python -m ng.ras.sanaei_mirror bundle sanaei-v3.9.0.tar` on a machine that has it, copy the file, then
  `python -m ng.ras.sanaei_mirror import sanaei-v3.9.0.tar` (only the pinned names are taken, each hash-checked). The AccountingPlus
  GitHub release carries this bundle as an asset.

## Reinstall, update, rollback, removal

- **Reinstall** (`reinstall: true`) on a panel this deployment installed: the files are replaced from the chosen source, the panel
  database in `/etc/x-ui` is kept, a new panel login is set and stored. The previous files are kept as `/usr/local/x-ui.previous`
  until the new panel logs in; any failure puts them back and starts the old panel (`rolled_back: previous_files_restored`).
- **Update**: a new version is added by pinning its files in `sanaei_mirror.FILES` (and the installer pin for the GitHub source) in a
  release of AccountingPlus. Only v3.9.0 is qualified today, so there is no second version to update to yet.
- **First install failure**: the service this run started is stopped and disabled (`rolled_back: service_stopped`); files are kept
  for a retry.
- **Removal**: the existing server decommission (`ng/tunnels/decommission.py`) removes only a panel whose marker says this deployment
  installed it, after taking a backup.

## Evidence (2026-12-10, disposable Ubuntu 24.04 containers on the development server, product code of this branch)

Direct (ng.ras.sanaei_install with the real `ServerRunner`):

| Check | Local copy | GitHub |
|---|---|---|
| Fresh install, real login with the new panel login | PASS (31.9 s, GitHub blocked in the container's `/etc/hosts`) | PASS (41.2 s) |
| Reinstall | PASS (33.4 s) | PASS (with copy-back protection) |
| Reinstall with a corrupt archive | refused `sanaei_archive_checksum_mismatch`, old panel still logs in, service active | n/a |
| GitHub blocked | not needed | refused `github_unreachable`, service stopped |
| Service | active, enabled, `x-ui -v` = 3.9.0, Xray 26.9.30, port 2053 listening | same |
| Installed files | x-ui, xray, /usr/bin/x-ui, unit: SHA-256 prefixes 3dd25b795220, 96efb28b8b20, d28959cb5da8, 513f84fd2be1 | identical |
| Decommission backup + removal | backup 13 files; removal left nothing (`leftovers: []`) | same |

Through the AccountingPlus API (throw-away SQLite database): server registered with key authentication and the confirmed ed25519
host key (the key is never returned), writes approved, preview shows the source and steps without any password, install job
succeeded for both sources, the panel was registered (`origin: installed`, loopback URL reached through SSH), **Test** answered
`authenticated`, a panel backup was taken and verified.

Not proven here: restoring a panel backup with real customer clients onto a panel (the backup-management lab tests cover it), arm64
on real hardware, and any customer-facing panel (none was touched).
