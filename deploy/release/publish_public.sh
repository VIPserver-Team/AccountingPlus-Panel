#!/bin/bash
# Export the committed tree, without internal operations material, into the public repository checkout and commit it there.
#   deploy/release/publish_public.sh <public checkout> "<commit message>"
# The public history is its own: no private commit or file outside this list ever reaches it.
set -euo pipefail
DEST=$1; MESSAGE=$2
SRC=$(git rev-parse --show-toplevel)
EXCLUDE=(graphify-out docs/ops docs/bugs docs/handoff docs/release tools AGENTS.md CLAUDE.md
         docs/radius/CAPACITY-NATIVE-2026-12-09.md docs/radius/CAPACITY-NATIVE-2026-12-10-INSTALLED.md)
[ -d "$DEST/.git" ] || git init -q -b main "$DEST"
find "$DEST" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
git -C "$SRC" archive HEAD | tar -x -C "$DEST"
for path in "${EXCLUDE[@]}"; do rm -rf "${DEST:?}/$path"; done
# a last guard: no real key, token or server address may leave (placeholders and test fixtures are recognised as such)
python3 - "$DEST" <<'PY'
import pathlib, re, sys
rules = {"private key": re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----\r?\n[A-Za-z0-9+/=]{60,}\r?\n"),
         "github token": re.compile(rb"\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{30,}"),
         "telegram token": re.compile(rb"\b[0-9]{8,10}:AA(?!A{20})(?![A-Za-z0-9_-]*synthetic)[A-Za-z0-9_-]{33}\b"),
         "real server address": re.compile(rb"194\.39\.254\.|78\.157\.62\.206|80\.210\.19\.78")}
found = [(str(p), name) for p in pathlib.Path(sys.argv[1]).rglob("*") if p.is_file() and ".git" not in p.parts
         for name, rule in rules.items() if rule.search(p.read_bytes())]
for item in found:
    print("REFUSED:", *item)
sys.exit(1 if found else 0)
PY
git -C "$DEST" add -A
git -C "$DEST" -c user.name="VIPServer Team" -c user.email="VIPserver-Team@users.noreply.github.com" commit -q -m "$MESSAGE" && git -C "$DEST" log --oneline -1
