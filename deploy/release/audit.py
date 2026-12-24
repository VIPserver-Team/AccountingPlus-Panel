#!/usr/bin/env python3
"""Scan reachable Git objects and release files without reporting matched values."""

import argparse
import gzip
import io
import json
import os
import re
import subprocess
import tarfile
import zipfile
from pathlib import Path

LIMIT = 96 * 1024**2
PRIVATE_PATH = re.compile(
    r"(?:^|/)(?:\.env(?:\..*)?|(?:id_(?:rsa|ed25519|ecdsa)|database\.url)|"
    r"[^/]+\.(?:key|p12|pfx|sqlite3?|dump|pgdump|ngbak|password|secret))(?:$|/)", re.I,
)
RULES = {
    "private-key": rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\r\n]+[A-Za-z0-9+/=]{24,}",
    "github-token": rb"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b",
    "telegram-token": rb"(?<![0-9])[0-9]{7,12}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])",
    "aws-access-key": rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
    "credential-in-db-url": rb"(?:postgres(?:ql)?(?:\+\w+)?|mysql(?:\+\w+)?|mongodb(?:\+srv)?)://[^/\s:@'\"<>]+:[^/\s@'\"<>]+@",
    "sql-database-dump": rb"(?m)^-- (?:PostgreSQL database dump|MySQL dump |MariaDB dump )",
}
RULES = {name: re.compile(pattern) for name, pattern in RULES.items()}


def scan(path, content, findings, depth=0):
    def report(rule):
        findings.append({"path": path, "rule": rule})

    if PRIVATE_PATH.search(path.split("!")[-1]) and not path.endswith((".env.example", ".env.sample")):
        report("credential-or-dump-path")
    if content.startswith((b"SQLite format 3\x00", b"PGDMP", b"NGBAK")):
        report("database-or-backup-format")
    archive = (content.startswith((b"\x1f\x8b", b"PK\x03\x04")) or content[257:262] == b"ustar")
    if not archive:
        for rule, pattern in RULES.items():
            if pattern.search(content):
                report(rule)
        return
    if depth >= 3:
        report("archive-depth-limit")
        return
    try:
        if content.startswith(b"\x1f\x8b"):
            with gzip.GzipFile(fileobj=io.BytesIO(content)) as stream:
                expanded = stream.read(LIMIT + 1)
            if len(expanded) > LIMIT:
                report("scan-size-limit")
            else:
                scan(path + "!gzip", expanded, findings, depth + 1)
        elif content.startswith(b"PK\x03\x04"):
            with zipfile.ZipFile(io.BytesIO(content)) as container:
                entries = container.infolist()
                if len(entries) > 50000 or sum(e.file_size for e in entries) > LIMIT:
                    report("scan-size-limit")
                    return
                for entry in entries:
                    if not entry.is_dir():
                        scan(path + "!" + entry.filename, container.read(entry), findings, depth + 1)
        else:
            with tarfile.open(fileobj=io.BytesIO(content), mode="r:") as container:
                entries = container.getmembers()
                if len(entries) > 50000 or sum(e.size for e in entries) > LIMIT:
                    report("scan-size-limit")
                    return
                for entry in entries:
                    if entry.isfile():
                        scan(path + "!" + entry.name, container.extractfile(entry).read(), findings, depth + 1)
                    elif not entry.isdir():
                        report("archive-nonregular-member")
    except (OSError, EOFError, RuntimeError, ValueError, tarfile.TarError, zipfile.BadZipFile):
        report("archive-scan-failed")


def git_inventory(repo, revision, findings):
    # Use a full hexadecimal object name as a single revision, with no untrusted options.
    if not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise ValueError("Supply a full Git commit")
    lst = subprocess.check_output(["git", "rev-list", "--objects", revision], cwd=repo).splitlines()
    count = 0
    with subprocess.Popen(["git", "cat-file", "--batch"], cwd=repo, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE) as cat:
        for line in lst:
            oid, _, name = line.partition(b" ")
            cat.stdin.write(oid + b"\n")
            cat.stdin.flush()
            _, kind, raw_size = cat.stdout.readline().split()
            size = int(raw_size)
            path = name.decode("utf-8", "replace") or kind.decode()
            if size > LIMIT:
                findings.append({"path": path, "rule": "scan-size-limit", "object": oid.decode()})
            if kind in {b"blob", b"commit"} and size <= LIMIT:
                start = len(findings)
                scan(path, cat.stdout.read(size), findings)
                for item in findings[start:]:
                    item["object"] = oid.decode()
                count += 1
            else:
                while size:
                    chunk = cat.stdout.read(min(size, 1024**2))
                    if not chunk:
                        raise ValueError("Incomplete Git object stream")
                    size -= len(chunk)
            if cat.stdout.read(1) != b"\n":
                raise ValueError("Incomplete Git object stream")
        cat.stdin.close()
        if cat.wait() != 0:
            raise ValueError("Git object scan failed")
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision")
    parser.add_argument("--artifact", action="append", default=[], type=Path)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    if not args.revision and not args.artifact:
        parser.error("provide a revision or artifacts to audit")
    findings = []
    objects = git_inventory(Path.cwd(), args.revision, findings) if args.revision else 0
    for asset in args.artifact:
        if asset.stat().st_size > LIMIT:
            findings.append({"path": asset.name, "rule": "scan-size-limit"})
        else:
            scan(asset.name, asset.read_bytes(), findings)
    with open(args.report, "x", opener=lambda path, flags: os.open(path, flags, 0o600)) as out:
        json.dump({"git_objects": objects, "artifacts": len(args.artifact), "findings": findings}, out, indent=2)
    print(f"Scanned {objects} Git objects and {len(args.artifact)} artifacts. Findings: {len(findings)}.")
    return int(bool(findings))


if __name__ == "__main__":
    raise SystemExit(main())
