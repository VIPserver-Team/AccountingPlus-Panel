#!/bin/sh
# Installs the read-only PPP session reader on the AccountingPlus server. Run as root, from a copy of this directory.
#
#   sudo ./install.sh                                  DRY-RUN: prints every step and changes nothing
#   sudo ./install.sh --apply                          creates the key and an EMPTY router list, installs the units. The timer is NOT started.
#   sudo ./install.sh --pin-host-key HOST PORT FINGERPRINT
#                                                      reads the router's SSH host key and pins it ONLY if its fingerprint equals the one you give (SHA256:...)
#   sudo ./install.sh --enable                         starts the timer; refuses unless a router is configured and a host key is pinned
#   sudo ./install.sh --disable | --uninstall          stops it / removes the units (the key and the router list are kept)
#
# What it changes: a directory /var/lib/vpnplus-nextgen/ppp-collector (owned by the application user, 0700) holding an RSA key pair made for this reader only,
# a router list (empty until you fill it in) and the pinned host keys; and two systemd units. It never connects to a router except to read a host key for
# --pin-host-key, never edits a router, FreeRADIUS, the firewall, the database or a customer, and starts nothing until --enable.
#
# The paths can be overridden by environment variables only so that tests/test_ppp_collector_install.py can run this script against a scratch directory.
set -eu

MODE=dry
case "${1:-}" in
  --apply) MODE=apply ;; --enable) MODE=enable ;; --disable) MODE=disable ;; --uninstall) MODE=uninstall ;; --pin-host-key) MODE=pin ;; "") ;;
  *) echo "usage: $0 [--apply|--pin-host-key HOST PORT FINGERPRINT|--enable|--disable|--uninstall]" >&2; exit 2 ;;
esac
HERE=$(cd "$(dirname "$0")" && pwd)
STATE=${STATE:-/var/lib/vpnplus-nextgen/ppp-collector}
UNITS=${UNITS:-/etc/systemd/system}
APP_USER=${APP_USER:-deployer}
APP_DIR=${APP_DIR:-/home/deployer/vpnplus-nextgen}

say() { printf '%s\n' "$*"; }
step() { say "- $*"; }
live() { [ "$MODE" != dry ]; }
run() { if live; then "$@"; else say "    would run: $*"; fi; }
own() { [ -n "${TEST_NOROOT:-}" ] || run chown "$@"; }
as_app() { if [ -n "${TEST_NOROOT:-}" ]; then "$@"; else runuser -u "$APP_USER" -- "$@"; fi; }

[ -n "${TEST_NOROOT:-}" ] || [ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }

configured_router() { python3 - "$STATE/routers.json" <<'PY'
import json, sys
try:
    data = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(1)
sys.exit(0 if any(isinstance(r, dict) and r.get("enabled", True) is True for r in data.get("routers", [])) else 1)
PY
}

case "$MODE" in
  disable) systemctl disable --now vpnplus-ppp-collector.timer; say "The timer is stopped."; exit 0 ;;
  uninstall)
    systemctl disable --now vpnplus-ppp-collector.timer || true
    rm -f "$UNITS/vpnplus-ppp-collector.timer" "$UNITS/vpnplus-ppp-collector.service"
    systemctl daemon-reload
    say "Removed the units. Kept $STATE (the key, the router list, the pinned host keys): delete it yourself if you no longer want them."; exit 0 ;;
  enable)
    [ -s "$STATE/known_hosts" ] || { echo "no pinned host key: run --pin-host-key first" >&2; exit 1; }
    configured_router || { echo "no enabled router in $STATE/routers.json: fill it in first" >&2; exit 1; }
    systemctl enable --now vpnplus-ppp-collector.timer; say "The timer is running (every 10 s)."; exit 0 ;;
  pin)
    HOST=${2:-}; PORT=${3:-}; EXPECTED=${4:-}
    [ -n "$HOST" ] && [ -n "$PORT" ] && [ -n "$EXPECTED" ] || { echo "usage: $0 --pin-host-key HOST PORT SHA256:fingerprint" >&2; exit 2; }
    TMPKEY=$(mktemp); trap 'rm -f "$TMPKEY"' EXIT
    ssh-keyscan -t rsa -p "$PORT" "$HOST" > "$TMPKEY" 2>/dev/null || true
    [ -s "$TMPKEY" ] || { echo "could not read an RSA host key from $HOST:$PORT" >&2; exit 1; }
    SEEN=$(ssh-keygen -lf "$TMPKEY" -E sha256 | awk '{print $2}')
    WANT=$EXPECTED; case "$WANT" in SHA256:*) ;; *) WANT="SHA256:$WANT" ;; esac
    say "the router presents:  $SEEN"; say "you said to expect:   $WANT"
    [ "$SEEN" = "$WANT" ] || { echo "FINGERPRINTS DIFFER: nothing was pinned" >&2; exit 1; }
    touch "$STATE/known_hosts"; cat "$TMPKEY" >> "$STATE/known_hosts"; chmod 0600 "$STATE/known_hosts"; own "$APP_USER:$APP_USER" "$STATE/known_hosts"
    say "Pinned. Connections will be refused if the router ever presents a different key."; exit 0 ;;
esac

[ "$MODE" = dry ] && say "DRY-RUN: nothing is changed. Run with --apply to install."

step "preconditions"
for tool in ssh ssh-keygen ssh-keyscan python3; do command -v "$tool" >/dev/null || { echo "$tool not found" >&2; exit 1; }; done
id "$APP_USER" >/dev/null 2>&1 || { echo "user $APP_USER not found" >&2; exit 1; }
[ -f "$APP_DIR/backend/ng/radius/ppp_collector.py" ] || { echo "the reader is not deployed ($APP_DIR/backend/ng/radius/ppp_collector.py): deploy the panel code first" >&2; exit 1; }
say "    ok: ssh tools, user $APP_USER, the deployed reader"

step "create $STATE (owned by $APP_USER, 0700)"
run install -d -m 0700 "$STATE"
own "$APP_USER:$APP_USER" "$STATE"

step "create an RSA key pair for this reader only (RouterOS 6 cannot use ed25519); the private key never leaves this directory"
if [ -f "$STATE/id_rsa" ]; then say "    already exists and is kept"
elif live; then as_app ssh-keygen -q -t rsa -b 4096 -N "" -C "vpnplus-ppp-collector" -f "$STATE/id_rsa"
else say "    would run: ssh-keygen -t rsa -b 4096 -N '' -C vpnplus-ppp-collector -f $STATE/id_rsa (as $APP_USER)"; fi

step "create an empty router list (nothing is read from any router until you fill it in and run --enable)"
if [ -f "$STATE/routers.json" ]; then say "    already exists and is kept"
elif live; then
  printf '%s\n' '{' '  "url": "http://127.0.0.1:8080",' '  "token_file": "/etc/vpnplus-nextgen/radius.token",' '  "routers": []' '}' > "$STATE/routers.json"
  chmod 0600 "$STATE/routers.json"; own "$APP_USER:$APP_USER" "$STATE/routers.json"
else say "    would write $STATE/routers.json with an empty router list"; fi

step "install the units (the timer is NOT enabled)"
for unit in vpnplus-ppp-collector.service vpnplus-ppp-collector.timer; do run install -m 0644 "$HERE/$unit" "$UNITS/$unit"; done
if live && [ -z "${TEST_NOROOT:-}" ]; then systemd-analyze verify "$UNITS/vpnplus-ppp-collector.service" "$UNITS/vpnplus-ppp-collector.timer"; fi
run systemctl daemon-reload

if [ "$MODE" = apply ]; then
  say ""; say "Public key to give the router user (import it for that user on the router):"; cat "$STATE/id_rsa.pub"
  say "Installed. The timer is NOT running: see docs/integration/PROTOCOL-DETECTION.md for the router steps, then --pin-host-key and --enable."
else say "Dry-run finished. Nothing was changed."; fi
exit 0
