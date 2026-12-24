#!/usr/bin/env python3
"""Combine redacted release scan findings into an exact Owner review receipt."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path


def run(argv, logfile):
    with logfile.open("x") as out:
        result = subprocess.run(argv, stdout=out, stderr=subprocess.STDOUT)
    if result.returncode not in (0, 1):
        raise RuntimeError("Release scanner failed. Inspect the private diagnostics.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scanner", required=True, type=Path)
    parser.add_argument("--scratch", required=True, type=Path)
    parser.add_argument("--assets", required=True, type=Path)
    parser.add_argument("--revision", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-f0-9]{40}", args.revision):
        parser.error("supply the full candidate revision")
    if args.assets.resolve() == args.scratch.resolve() or args.assets.resolve() in args.scratch.resolve().parents:
        parser.error("keep private audit diagnostics outside the release assets")
    inventory = args.scratch / "inventory.json"
    history = args.scratch / "history.json"
    artifacts = args.scratch / "artifacts.json"
    release_assets = sorted(args.assets.iterdir())
    if (len(release_assets) != 4 or not all(path.is_file() and not path.is_symlink() for path in release_assets)
            or not {"accountingplus-bootstrap.py", "accountingplus-release.json", "SHA256SUMS"}
            <= {path.name for path in release_assets}):
        parser.error("audit the exact four release files")
    run([sys.executable, str(Path(__file__).with_name("audit.py")), "--revision", args.revision, "--report", str(inventory),
         *(part for asset in release_assets for part in ("--artifact", str(asset)))], args.scratch / "inventory.log")
    shared = ["--redact=100", "--no-banner", "--no-color", "--max-archive-depth=3", "--max-decode-depth=2",
              "--report-format=json"]
    run([str(args.scanner), "git", "--log-opts=" + args.revision, *shared,
         "--report-path=" + str(history), "."], args.scratch / "history.log")
    run([str(args.scanner), "dir", *shared, "--report-path=" + str(artifacts), str(args.assets)],
        args.scratch / "artifacts.log")

    def metadata(path, flatten=False):
        return [{"rule": row["RuleID"], "file": row["File"].removeprefix(str(args.assets.absolute()) + "/").removeprefix(str(args.assets.resolve()) + "/") if flatten else row["File"],
                 "line": row["StartLine"], "commit": row.get("Commit", "")} for row in json.loads(path.read_text()) or []]

    findings = {"revision": args.revision, "history": metadata(history), "artifacts": metadata(artifacts, True),
                "inventory": json.loads(inventory.read_text())["findings"],
                "asset_digests": {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in release_assets}}
    for field in ("history", "artifacts", "inventory"):
        findings[field].sort(key=lambda row: json.dumps(row, sort_keys=True))
    data = json.dumps(findings, sort_keys=True).encode()
    receipt = hashlib.sha256(data).hexdigest()
    (args.scratch / "finding-set.json").write_bytes(data + b"\n")
    total = sum(len(findings[field]) for field in ("history", "artifacts", "inventory"))
    print(f"{total} findings. Exact review digest: {receipt}")
    if total and os.environ.get("REVIEW_DIGEST", "") != receipt:
        print("Publication remains blocked pending review of every finding and the exact artifact digests.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
