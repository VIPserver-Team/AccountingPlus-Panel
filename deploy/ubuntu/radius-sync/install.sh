#!/bin/sh
# Installs (or removes) the RADIUS activation agent on the AccountingPlus server. Run as root, from a copy of this directory.
#
#   sudo ./install.sh              DRY-RUN: prints every step and changes nothing
#   sudo ./install.sh --apply      installs
#   sudo ./install.sh --uninstall  removes the agent, its units, the include line and its firewall chain (FreeRADIUS clients.conf is never touched)
#
# What it changes, and only this: /usr/local/sbin/vpnplus-radius-sync, three units under /etc/systemd/system, one new file
# /etc/freeradius/3.0/ng-clients.conf (header only, no client), ONE added line "$INCLUDE ng-clients.conf" in /etc/freeradius/3.0/radiusd.conf (backed up first,
# FreeRADIUS configuration checked, restored on any failure), and two directories. FreeRADIUS is NOT restarted: it reads the new include at its next start,
# which the first activation performs. Nothing is allowed through the firewall by installing. clients.conf, the dedicated MikroTik client, every existing
# firewall rule and the vpnplus-radius-firewall unit are not touched.
#
# The paths below can be overridden by environment variables only so that tests/test_radius_sync_install.py can run this script against a scratch directory.
set -eu

MODE=dry
case "${1:-}" in --apply) MODE=apply ;; --uninstall) MODE=uninstall ;; "") ;; *) echo "usage: $0 [--apply|--uninstall]" >&2; exit 2 ;; esac
HERE=$(cd "$(dirname "$0")" && pwd)
FR=${FR:-/etc/freeradius/3.0}
SYNC=${SYNC:-/var/lib/vpnplus-nextgen/radius-sync}
STATE=${STATE:-/var/lib/vpnplus-radius-sync}
UNITS=${UNITS:-/etc/systemd/system}
BIN=${BIN:-/usr/local/sbin/vpnplus-radius-sync}
API_USER=${API_USER:-deployer}
FR_GROUP=${FR_GROUP:-freerad}
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
BACKUP=$STATE/install-backup/$STAMP
HEADER='# Managed by AccountingPlus (RAS > RADIUS activation). Do not edit by hand: the next activation rewrites this file.
# Clients defined in clients.conf are not listed here and are never changed by it.'
TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT

say() { printf '%s\n' "$*"; }
step() { say "- $*"; }
live() { [ "$MODE" != dry ]; }
run() { if live; then "$@"; else say "    would run: $*"; fi; }
own() { [ -n "${TEST_NOROOT:-}" ] || run chown "$@"; }          # ownership is only skipped by the test harness, which is not root

[ -n "${TEST_NOROOT:-}" ] || [ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
[ "$MODE" = dry ] && say "DRY-RUN: nothing is changed. Run with --apply to install."

include_line() { grep -q '^\$INCLUDE ng-clients.conf$' "$FR/radiusd.conf"; }
add_include() { awk '{ print } /^\$INCLUDE clients.conf$/ { print "$INCLUDE ng-clients.conf" }' "$FR/radiusd.conf" > "$TMP" && cat "$TMP" > "$FR/radiusd.conf"; }
drop_include() { grep -v '^\$INCLUDE ng-clients.conf$' "$FR/radiusd.conf" > "$TMP" || true; cat "$TMP" > "$FR/radiusd.conf"; }

if [ "$MODE" = uninstall ]; then
  step "stop and disable the units"
  systemctl disable --now vpnplus-radius-sync.path || true
  systemctl disable vpnplus-radius-sync-restore.service || true
  step "remove the firewall chain (the jump rule, then the chain)"
  while iptables -C INPUT -p udp --dport 1812:1813 -j NG_RADIUS_CLIENTS 2>/dev/null; do iptables -D INPUT -p udp --dport 1812:1813 -j NG_RADIUS_CLIENTS; done
  if iptables -S NG_RADIUS_CLIENTS >/dev/null 2>&1; then iptables -F NG_RADIUS_CLIENTS; iptables -X NG_RADIUS_CLIENTS; fi
  step "remove the include line from radiusd.conf (backup first), then check the configuration"
  mkdir -p "$BACKUP"; cp -p "$FR/radiusd.conf" "$BACKUP/radiusd.conf"
  drop_include
  freeradius -Cx -lstdout -d "$FR" >/dev/null || { cat "$BACKUP/radiusd.conf" > "$FR/radiusd.conf"; echo "FreeRADIUS check failed; radiusd.conf restored" >&2; exit 1; }
  step "remove the units and the program; keep $STATE (rollback copies) and $FR/ng-clients.conf for you to inspect"
  rm -f "$UNITS/vpnplus-radius-sync.path" "$UNITS/vpnplus-radius-sync.service" "$UNITS/vpnplus-radius-sync-restore.service" "$BIN"
  systemctl daemon-reload
  say "Removed. FreeRADIUS was not restarted: clients already loaded stay loaded until its next restart. Delete $FR/ng-clients.conf yourself if you want them gone."
  exit 0
fi

step "preconditions"
command -v freeradius >/dev/null || { echo "freeradius not found" >&2; exit 1; }
command -v iptables >/dev/null || { echo "iptables not found" >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 not found" >&2; exit 1; }
id "$API_USER" >/dev/null 2>&1 || { echo "user $API_USER not found" >&2; exit 1; }
grep -q '^\$INCLUDE clients.conf$' "$FR/radiusd.conf" || { echo "radiusd.conf has no '\$INCLUDE clients.conf' line to follow; not installing" >&2; exit 1; }
[ -n "${TEST_NOROOT:-}" ] || getent group "$FR_GROUP" >/dev/null || { echo "group $FR_GROUP not found" >&2; exit 1; }
say "    ok: freeradius, iptables, python3, user $API_USER, group $FR_GROUP, include anchor present"
[ -f "$FR/ng-clients.conf" ] && say "    note: $FR/ng-clients.conf already exists and is kept"

step "back up radiusd.conf to $BACKUP"
run mkdir -p "$BACKUP"
run cp -p "$FR/radiusd.conf" "$BACKUP/radiusd.conf"

step "install the program: $BIN (root:root 0755)"
run install -m 0755 "$HERE/vpnplus-radius-sync" "$BIN"
own root:root "$BIN"

step "create the shared directory $SYNC (owned by $API_USER, 0700) and the private state directory $STATE (root, 0700)"
run install -d -m 0700 "$SYNC" "$SYNC/staged"
own "$API_USER:$API_USER" "$SYNC" "$SYNC/staged"
run install -d -m 0700 "$STATE" "$STATE/rollback" "$STATE/install-backup"

step "create the managed client file $FR/ng-clients.conf (header only, no client; root:$FR_GROUP 0640)"
if [ ! -f "$FR/ng-clients.conf" ]; then
  if live; then printf '%s\n' "$HEADER" > "$FR/ng-clients.conf"; chmod 0640 "$FR/ng-clients.conf"; else say "    would write the two header comment lines"; fi
  own "root:$FR_GROUP" "$FR/ng-clients.conf"
fi

step "add ONE line after '\$INCLUDE clients.conf' in radiusd.conf: \$INCLUDE ng-clients.conf"
if include_line; then say "    already present"
elif live; then add_include; else say "    would insert it after the clients.conf include"; fi

step "check the FreeRADIUS configuration (restore radiusd.conf if it fails)"
if live; then
  if ! freeradius -Cx -lstdout -d "$FR" >/dev/null 2>"$BACKUP/check.err"; then
    cat "$BACKUP/radiusd.conf" > "$FR/radiusd.conf"; echo "FreeRADIUS configuration check FAILED; radiusd.conf restored. Output kept in $BACKUP/check.err" >&2; exit 1
  fi
  say "    configuration OK"
else say "    would run: freeradius -Cx -lstdout -d $FR"; fi

step "install the units and check them"
for unit in vpnplus-radius-sync.service vpnplus-radius-sync.path vpnplus-radius-sync-restore.service; do
  run install -m 0644 "$HERE/$unit" "$UNITS/$unit"
done
if live; then systemd-analyze verify "$UNITS/vpnplus-radius-sync.service" "$UNITS/vpnplus-radius-sync.path" "$UNITS/vpnplus-radius-sync-restore.service"; fi
run systemctl daemon-reload

step "enable the request watcher and the boot restore, and take the first reading (no change to FreeRADIUS or the firewall)"
run systemctl enable --now vpnplus-radius-sync.path
run systemctl enable vpnplus-radius-sync-restore.service
run "$BIN" inspect --sync-dir "$SYNC" --state-dir "$STATE" --fr-dir "$FR"

[ "$MODE" = dry ] && say "Dry-run finished. Nothing was changed."
[ "$MODE" = apply ] && say "Installed. FreeRADIUS was not restarted and no firewall rule was added. The panel will now show the agent as ready."
exit 0
