#!/usr/bin/env python3
"""Build a verified release manifest or derive both consumer configurations."""

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

INSTALLER = Path(__file__).resolve().parents[1] / "installer"
sys.path.insert(0, str(INSTALLER))
from accountingplus import unpack  # noqa: E402

TAG = re.compile(r"v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)")
SHA = re.compile(r"[a-f0-9]{40}")
DIGEST = re.compile(r"[a-f0-9]{64}")
REPO = re.compile(r"[A-Za-z0-9-]+/AccountingPlus(?:-Official)?", re.I)
ARCHIVE = re.compile(r"accountingplus-[a-zA-Z0-9.-]+\.tar\.gz")
MANIFEST = "accountingplus-release.json"
BOOTSTRAP = "accountingplus-bootstrap.py"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def git(*argv):
    return subprocess.check_output(["git", *argv])


def identity(repo, tag, commit, base):
    if not REPO.fullmatch(repo) or not TAG.fullmatch(tag) or not SHA.fullmatch(commit) or not SHA.fullmatch(base):
        raise ValueError("Invalid release repository, version or full revision")
    if commit == base:
        raise ValueError("A release must advance the installed revision")


def prepare(args):
    identity(args.repository, args.version, args.revision, args.base)
    clean_root = getattr(args, "clean_root", None)
    if clean_root and not args.clean_baseline:
        raise ValueError("A clean root is allowed only in a clean-baseline release")
    if args.clean_baseline:
        root = clean_root or args.revision
        if not SHA.fullmatch(root) or git("rev-list", "--max-parents=0", args.revision).decode().split() != [root]:
            raise ValueError("Candidate must descend from exactly the approved clean Git root")
        if args.base in git("rev-list", args.revision).decode().split():
            raise ValueError("The installed revision is already in the approved clean history")
    elif subprocess.run(["git", "merge-base", "--is-ancestor", args.base, args.revision]).returncode:
        raise ValueError("Candidate does not descend from the verified production revision")
    if not ARCHIVE.fullmatch(args.archive.name) or args.bootstrap.name != BOOTSTRAP:
        raise ValueError("Unexpected release artifact name")
    if args.bootstrap.read_bytes() != git("show", args.revision + ":deploy/installer/bootstrap.py"):
        raise ValueError("Bootstrap differs from the selected source")
    archive_digest = digest(args.archive)
    with tempfile.TemporaryDirectory(prefix="accountingplus-release-verify-") as staging:
        payload = Path(staging)
        embedded = unpack(args.archive, archive_digest, payload)
        if (embedded.get("version") != args.version or embedded.get("application_commit") != args.revision
                or embedded.get("installer_commit") != args.revision
                or embedded.get("schema") != args.schema or embedded.get("architectures") != ["amd64"]
                or embedded.get("ubuntu") != ["24.04"]):
            raise ValueError("Installer manifest does not match the reviewed release identity")
        installed = json.loads((payload / "DEPLOYED_REVISION").read_text())
        if (installed.get("commit"), installed.get("version"), installed.get("schema_head")) != (
            args.revision, args.version, args.schema
        ):
            raise ValueError("Packaged installed revision metadata differs")
        paths = git("ls-tree", "-rz", "--name-only", args.revision, "--", "backend/ng").decode().split("\0")
        expected = {name for name in paths if name}
        listed = {name for name in embedded["files"] if name.startswith("backend/ng/")}
        if listed != expected:
            raise ValueError("Installer runtime inventory differs from Git")
        for name in expected:
            if hashlib.sha256(git("show", args.revision + ":" + name)).hexdigest() != embedded["files"][name]:
                raise ValueError("Installer runtime bytes differ from Git")
        if (payload / "frontend/dist/index.html").read_bytes() != git("show", args.revision + ":frontend/dist/index.html"):
            raise ValueError("Installer and System Update panel builds differ")
        for name, sha in embedded["files"].items():
            if name.startswith("frontend/dist/") and hashlib.sha256(git("show", args.revision + ":" + name)).hexdigest() != sha:
                raise ValueError("Installer and System Update panel asset bytes differ")
    assets = {"archive": {"name": args.archive.name, "sha256": archive_digest},
              "bootstrap": {"name": args.bootstrap.name, "sha256": digest(args.bootstrap)}}
    result = {"format": 1, "repository": args.repository, "version": args.version, "revision": args.revision,
              "base_revision": args.base, "schema": args.schema, "assets": assets,
              "lineage": "clean-baseline" if args.clean_baseline else "forward"}
    if clean_root:
        result["clean_root"] = clean_root
    manifest = args.output / MANIFEST
    with manifest.open("x") as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write("\n")
    pairs = [(asset["name"], asset["sha256"]) for asset in assets.values()] + [(MANIFEST, digest(manifest))]
    with (args.output / "SHA256SUMS").open("x") as stream:
        stream.writelines(f"{sha}  {name}\n" for name, sha in sorted(pairs))
    print(json.dumps(result, indent=2))


def settings(args):
    if not DIGEST.fullmatch(args.manifest_sha256) or digest(args.manifest) != args.manifest_sha256:
        raise ValueError("Manifest does not match the independent approval")
    obj = json.loads(args.manifest.read_text())
    repo, tag, commit = obj["repository"], obj["version"], obj["revision"]
    identity(repo, tag, commit, obj["base_revision"])
    if obj.get("format") != 1:
        raise ValueError("Unsupported release manifest")
    github_repo = json.loads(args.repository_metadata.read_text())
    release = json.loads(args.release_metadata.read_text())
    source = f"https://api.github.com/repos/{repo}/releases/"
    if (github_repo.get("full_name") != repo or github_repo.get("private") is not True
            or release.get("immutable") is not True or release.get("draft") is not False
            or release.get("prerelease") is not False or release.get("tag_name") != tag
            or not str(release.get("url")).startswith(source) or args.tag_commit != commit):
        raise ValueError("GitHub release identity, visibility or immutability differs from approval")
    assets = {entry["name"]: entry for entry in release["assets"] if entry.get("state") == "uploaded"}
    approved = obj["assets"]
    archive, bootstrap = approved["archive"], approved["bootstrap"]
    if not ARCHIVE.fullmatch(archive["name"]) or bootstrap["name"] != BOOTSTRAP:
        raise ValueError("Unsupported asset names")
    if set(assets) != {archive["name"], bootstrap["name"], MANIFEST, "SHA256SUMS"}:
        raise ValueError("GitHub uploaded assets differ from the approved list")
    entries = (archive, bootstrap, {"name": MANIFEST, "sha256": args.manifest_sha256})
    sums = "".join(f"{entry['sha256']}  {entry['name']}\n" for entry in sorted(entries, key=lambda entry: entry["name"]))
    for asset in (*entries, {"name": "SHA256SUMS", "sha256": hashlib.sha256(sums.encode()).hexdigest()}):
        if assets[asset["name"]]["digest"] != "sha256:" + asset["sha256"]:
            raise ValueError("GitHub asset digest differs from the approved manifest")
    output = {"system_update": {"repository": repo, "approved": {tag: commit}},
              "installer": {"repository": repo, "version": tag, "revision": commit,
                            "asset_id": assets[archive["name"]]["id"], "sha256": archive["sha256"],
                            "bootstrap_asset_id": assets[BOOTSTRAP]["id"], "bootstrap_sha256": bootstrap["sha256"]}}
    print(json.dumps(output, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    package = commands.add_parser("prepare")
    for flag in ("repository", "version", "revision", "base", "schema"):
        package.add_argument("--" + flag, required=True)
    package.add_argument("--clean-baseline", action="store_true")
    package.add_argument("--clean-root", help="Exact already-approved publication root")
    for flag in ("archive", "bootstrap", "output"):
        package.add_argument("--" + flag, required=True, type=Path)
    derive = commands.add_parser("settings")
    for flag in ("manifest", "repository-metadata", "release-metadata"):
        derive.add_argument("--" + flag, required=True, type=Path)
    derive.add_argument("--manifest-sha256", required=True)
    derive.add_argument("--tag-commit", required=True)
    args = parser.parse_args()
    if args.command == "prepare":
        prepare(args)
    else:
        settings(args)


if __name__ == "__main__":
    main()
