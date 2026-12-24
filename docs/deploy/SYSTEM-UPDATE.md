# System Update

The true Owner can check, preview and install an approved AccountingPlus update from Settings. The installed Git revision comes from the deployment or installer manifest. Builds without a release tag are identified as unversioned deployments. The database schema comes from the live database.

## Release source and worker

The existing production layout uses `deploy/ubuntu/deploy.py` over the approved workstation's strict-host-key SSH alias. Run `deploy/ubuntu/system_update_worker.py` in the qualified Python deployment environment on that same authorized workstation. Keep it running independently of the API. The worker takes a local advisory lock and polls the production queue. The browser supplies only a fixed action. It never supplies a command, repository, release URL, credential, filesystem path or Git revision.

The Owner must first approve an independent AccountingPlus GitHub repository, ensure approved release tags have complete forward history from the installed revision, and publish a stable immutable release. No repository or release is created by the worker. Store a mode-0600 JSON file on the authorized workstation under the normal AccountingPlus configuration directory. It contains:

- `repository`: the Owner-approved GitHub namespace and repository slug.
- `approved`: a mapping of stable `vMAJOR.MINOR.PATCH` release tags to independently approved full Git commit IDs.
- `token`: optional GitHub API read token for a private repository. Use the workstation's existing Git credential helper to fetch a private tag. The token stays on the workstation.

After the update feature itself has been deployed and an immutable release exists, run `python deploy/ubuntu/system_update_worker.py --config PATH --target-config PRIVATE_TARGET_JSON` in the deployment environment. Protect the workstation's output logs. Only fixed deployment stages, the approved release notes, plan counts and rollback references are sent to the panel.

The release tag must resolve to the pinned commit and its history must prove that the installed commit is an ancestor. A release older than or equal to an installed semantic version is refused when its commit differs. An absent installed commit, unpublished history, mutable release, stale worker or missing release configuration leaves installation disabled. A preview authorizes only the same installed revision, candidate revision and schema transition. The worker verifies the release again when it handles every job and the deployment gate checks the expected installed revision under the apply lock.

## Deployment and recovery

The existing gate runs its full tests for an install, creates and verifies a backup, stages the reviewed files, rehearses migrations on a disposable database, records a rollback copy, restarts the components selected by the gate, and checks health and integrity. Preview runs the gate's read-only dry run. Deployment data is under the AccountingPlus state directory in `system-update/queue.sqlite`. It survives API restarts and does not alter the accounting schema.

An interrupted install or a failure after the apply phase begins stops further installs pending operator inspection. Use the backup ID, rollback directory and protected workstation diagnostics with the deployment runbook. The panel does not automatically roll back code or restore the live database. The recovery state must be cleared by the authorized deployment operator only after reconciling the files, revision and database state. The rollback snapshot includes the previous revision marker when it exists. Restore it with the matching files and verify both before re-enabling updates. Preserve the original queue as recovery evidence before replacing it. Do not run a manual deployment and the update worker concurrently.

The worker currently targets the established Ubuntu production deployment layout. A separate fresh-server installer uses its own root management CLI and paths. The Settings page remains disabled where the corresponding trusted worker is absent.


## Clean baseline transition

The Web worker never installs a commit that cannot prove forward ancestry to the installed SHA. For the initial transition to the published history, independently approve the exact old and new revisions, target, schema and immutable release manifest SHA-256 in a private mode-0600 approval file. A release of a clean descendant also pins the unchanged publication root in both the manifest and the receipt as `clean_root`. The file fields are `from_revision`, `to_revision`, `schema`, `target`, `manifest_sha256` and `confirmation` set to `approve-clean-baseline`. The target JSON supplies SSH identity, target paths and URL, using the fields defined by `Target` in the gate. It stays outside Git. Its optional `open_sessions_policy` defaults to `ask`.

Use the verified deployment gate's `--baseline-approval` and `--baseline-manifest` options with this receipt. Preview first. Without a baseline approval, the operator CLI also requires forward ancestry. This mode requires a candidate with exactly the approved publication root, preserves schema, binds the public target, and compares the original deployed revision again under the apply lock. The production gate still requires its full tests, backup, rehearsal, rollback snapshot and health verification. Record the manifest digest in `DEPLOYED_REVISION`. Only after the new baseline is installed can the normal updater install its verified descendants. Retain prior Git history and rollback archives in the existing private storage.

For private GitHub downloads, give the worker and installer separate repository-scoped Contents: read credentials. The worker stores the API token in its private mode-0600 configuration and uses the workstation's credential helper for Git. The installer accepts a protected token file, passes the token only in the GitHub API Authorization header, and leaves it off signed download redirects. Keep the bootstrap and archive digests from the same approved manifest. GitHub configuration and release publishing are separate Owner actions.
