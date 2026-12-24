# Verified one-line fresh installation

**Quick install (public repository, no token):** `bash <(curl -fsSL https://raw.githubusercontent.com/VIPserver-Team/AccountingPlus-Panel/main/install.sh)`. The rest of this page describes the verified bootstrap that the one-line script calls.

The fresh installer supports Ubuntu 24.04 LTS amd64 with systemd. It reuses the PostgreSQL, migration, systemd, nginx, HTTPS, FreeRADIUS and Owner-login checks from the qualified installer. ARM64 and provider configuration are outside this release.

Build the approved committed application revision with `deploy/installer/build.py --app-commit FULL_COMMIT --version APPROVED_TAG --output PRIVATE_BUILD_DIR`. The build produces a release tarball and a separate `accountingplus-bootstrap.py` entry point, each with an independently distributable SHA-256. The tarball inventory separately pins each packaged file. The build version must match the approved immutable stable GitHub release tag.

The eventual one-line command must fetch an Owner-approved HTTPS copy of the bootstrap into a private temporary directory, verify it against the independently approved bootstrap SHA-256, and only then start it under sudo. Do not pipe a downloaded script into a shell. The bootstrap takes the following approved values:

- `--repository` and `--asset-id` identify the exact immutable GitHub release asset.
- `--version`, `--revision` and `--sha256` identify the expected stable tag, full application commit, and independently approved archive digest.
- `--token-file` is optional for private GitHub assets and must be a private regular file. Use a read-only GitHub credential. The bootstrap will not forward it to GitHub's download CDN.
- `--archive` replaces GitHub download for an offline rehearsal. It uses the same pinned version, revision, archive digest and inventory checks.

After validating archive identity, the bootstrap extracts the package into private temporary storage and calls the existing fresh installer. It refuses unsupported platforms and verifies the hash before extraction. The installer refuses existing or incomplete installations before provisioning. Application upgrades remain a separate management operation.

## Unattended installation

Pass `--config-file` to the verified bootstrap. The absolute file path must refer to a root-owned regular file with mode 0600. The JSON fields are `host`, `port`, `ssl`, `owner`, and `owner_password`. HTTPS additionally requires `email` and `accept_acme_terms: true`. Use a generated secret or your secret manager to materialize the file. Do not place the password in an argument, shell history or a repository. Remove the answer file after verifying the Owner login. Unattended HTTPS failure leaves an incomplete installation for inspection rather than silently enabling HTTP.

The installer preserves its root-only attempt journal at `/var/lib/accountingplus-install-attempt.json` and its installed metadata at `/var/lib/accountingplus-installer/installation.json`. The existing recovery runbook covers interrupted setup. Avoid invoking a fresh install again over partial state.

The delivery command can be issued after the Owner approves the destination, the immutable release is accessible, and the exact hosted bytes pass a clean Ubuntu acceptance run. A local archive rehearsal does not qualify the hosted release channel.
