# Installing AccountingPlus from the GitHub release

The release lives in the **private** repository `VIPserver-Team/AccountingPlus-Official` (it stays private). A server can download it
only with a GitHub credential that can read that repository. Each release page lists, for its version:

- `accountingplus-<commit12>-installer-<commit12>-rc.tar.gz`: the application and the installer, built from one qualified commit
- `accountingplus-bootstrap.py`: the verified entry point (it checks the archive's SHA-256 before extracting anything)
- `accountingplus-release.json` and `SHA256SUMS`: the version, full commit, schema and every asset's SHA-256
- `accountingplus-sanaei-3x-ui-v3.9.0-local-copy.tar`: the Sanaei local copy (optional, for servers that cannot reach GitHub)
- `accountingplus-android-<version>.tar`: the Android release served on the Application page (optional)

Target: a new Ubuntu 24.04 LTS amd64 server with systemd, root access, a public address or domain.

## 1. A read-only credential on the new server

Create a fine-grained GitHub token limited to `VIPserver-Team/AccountingPlus-Official` with **Contents: read-only** (nothing else). On
the server, as root, store it in a private file (never on the command line):

    install -m 600 /dev/null /root/github-token && nano /root/github-token

## 2. Download and check the bootstrap

Download `accountingplus-bootstrap.py` from the release page (or with `gh release download <version> -R VIPserver-Team/AccountingPlus-Official
-p accountingplus-bootstrap.py`), copy it to `/root/`, and compare its SHA-256 with the value in the release notes:

    sha256sum /root/accountingplus-bootstrap.py

## 3. Install

Values from the release notes: the version tag, the full commit, the archive's SHA-256 and the archive's asset id.

    sudo python3 /root/accountingplus-bootstrap.py --repository VIPserver-Team/AccountingPlus-Official \
      --asset-id <ARCHIVE_ASSET_ID> --version <vX.Y.Z> --revision <FULL_COMMIT> --sha256 <ARCHIVE_SHA256> \
      --token-file /root/github-token

The bootstrap downloads the exact asset through the GitHub API, never forwards the token to the download CDN, refuses any hash
mismatch, and starts the installer. The installer asks for the domain or IP, HTTPS, the web port and the Administrator password (the
sign-in name defaults to `Administrator`). Unattended installation: `--config-file` (see `ONE-LINE.md`). Delete `/root/github-token`
afterwards.

Offline alternative: download the archive elsewhere, copy it to the server, and use `--archive /path/to/archive` instead of
`--repository/--asset-id/--token-file` (the same version, commit and SHA-256 checks apply).

## 4. After the installation

- `sudo accountingplus` opens the management menu: status, backup, restore, SSL, upgrade, Reset Administrator password.
- Sanaei local copy: the install dialog offers **Download it to AccountingPlus now**. Without GitHub access, copy the Sanaei bundle and
  run `sudo -u accountingplus env PYTHONPATH=/opt/accountingplus/current/backend /opt/accountingplus/current/.venv/bin/python -m ng.ras.sanaei_mirror import <bundle.tar>`.
- Android download page: extract the Android bundle into a directory and run the same Python with
  `-m ng.clientapi.android_release import <directory>`.
- Native RADIUS is active after installation (`ng_radius.health()` is part of the installer's health check). RADIUS clients (NAS) are
  added in the panel and applied with **Activate**.

## Updates and rollback

`sudo accountingplus upgrade` takes an approved archive and its SHA-256, takes a verified backup, migrates, and keeps the previous
release for rollback. `sudo accountingplus restore` restores a verified backup. See `ONE-LINE.md` and the runbooks next to it.
