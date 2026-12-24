#!/bin/bash
# AccountingPlus one-command installer for a fresh Ubuntu 24.04 LTS (amd64) server.
#   bash <(curl -fsSL https://raw.githubusercontent.com/VIPserver-Team/AccountingPlus-Panel/main/install.sh)            # newest release
#   bash <(curl -fsSL https://raw.githubusercontent.com/VIPserver-Team/AccountingPlus-Panel/main/install.sh) v1.1.0-rc.1 # one version
# It downloads the release's installer archive and bootstrap, checks both against GitHub's SHA-256 and the release's SHA256SUMS,
# then starts the interactive installer. Nothing is installed when a check fails.
set -euo pipefail
REPO="${AP_REPO:-VIPserver-Team/AccountingPlus-Panel}"
WANT="${1:-latest}"
G='\033[32m'; Y='\033[33m'; R='\033[31m'; C='\033[36m'; N='\033[0m'
die() { echo -e "${R}$*${N}" >&2; exit 1; }
echo -e "${C}AccountingPlus Installation — By VIPServer Team${N}\n${G}Please Wait . . .${N}"
[ "$(id -u)" = 0 ] || die "Run as root (sudo -i)."
. /etc/os-release
[ "${ID:-}" = ubuntu ] && [ "${VERSION_ID:-}" = 24.04 ] || die "Ubuntu 24.04 LTS is required (found ${PRETTY_NAME:-unknown})."
[ "$(uname -m)" = x86_64 ] || die "amd64 (x86_64) is required."
command -v python3 >/dev/null && command -v curl >/dev/null || { apt-get update -qq && apt-get install -y -qq python3 curl ca-certificates >/dev/null; }
WORK=$(mktemp -d /root/accountingplus-setup.XXXXXX); chmod 700 "$WORK"; trap 'rm -rf "$WORK"' EXIT
API="https://api.github.com/repos/$REPO/releases"
if [ "$WANT" = latest ]; then curl -fsSL "$API?per_page=20" -o "$WORK/releases.json" || die "Cannot reach GitHub."
else curl -fsSL "$API/tags/$WANT" -o "$WORK/releases.json" || die "Release $WANT not found."; fi
python3 - "$WORK" <<'PY' || die "The release is incomplete or its checksums disagree; nothing was installed."
import json, re, sys, pathlib, urllib.request, hashlib
work = pathlib.Path(sys.argv[1]); data = json.loads((work / "releases.json").read_text())
item = data if isinstance(data, dict) else next(r for r in data if not r.get("draft"))
assets = {a["name"]: a for a in item["assets"]}
archive = next(n for n in assets if re.fullmatch(r"accountingplus-[0-9a-f]{12}-installer-[0-9a-f]{12}-rc\.tar\.gz", n))
get = lambda n: urllib.request.urlopen(urllib.request.Request(assets[n]["browser_download_url"], headers={"User-Agent": "AccountingPlus-install"}), timeout=180).read()
sums = dict(reversed(line.split()) for line in get("SHA256SUMS").decode().splitlines() if line.strip())
info = json.loads(get("accountingplus-release.json"))
for name in (archive, "accountingplus-bootstrap.py"):
    body = get(name); digest = hashlib.sha256(body).hexdigest()
    if digest != sums.get(name) or (assets[name].get("digest") or "sha256:" + digest) != "sha256:" + digest:
        raise SystemExit(f"checksum mismatch: {name}")
    (work / name).write_bytes(body)
(work / "env").write_text(f'TAG={item["tag_name"]}\nARCHIVE={archive}\nREVISION={info["revision"]}\nSHA={sums[archive]}\n')
print(f"\033[32mRelease {item['tag_name']}{' (pre-release)' if item.get('prerelease') else ''}: checksums verified\033[0m")
PY
. "$WORK/env"
AP_REPO="$REPO" python3 "$WORK/accountingplus-bootstrap.py" --archive "$WORK/$ARCHIVE" --version "$TAG" --revision "$REVISION" --sha256 "$SHA" </dev/tty
