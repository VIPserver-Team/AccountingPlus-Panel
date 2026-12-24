#!/bin/bash
# Reset the AccountingPlus TEST installation to a fresh, empty state (Owner directive 2026-12-10). Run as root ON THE SERVER:
#   sudo deploy/ubuntu/reset-installation.sh --confirm "RESET ALL ACCOUNTINGPLUS DATA"
# Order: verified recovery backup -> writers stopped -> backups moved out of the application's reach -> database + secret store reset
# (python -m ng.ops.reset_installation) -> writers started (defaults and scheduled jobs re-created) -> the now-empty NAS list applied to
# FreeRADIUS through the RADIUS agent -> verification -> clean-state backup. Contacts no router, panel, server or bot.
set -euo pipefail
CONFIRM="RESET ALL ACCOUNTINGPLUS DATA"
[ "${1:-}" = "--confirm" ] && [ "${2:-}" = "$CONFIRM" ] || { echo "usage: $0 --confirm \"$CONFIRM\"" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
APP=${APP:-/home/ramin/vpnplus-nextgen}
USER_=${SERVICE_USER:-ramin}
STATE=/var/lib/vpnplus-nextgen
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
ARCHIVE=/var/backups/accountingplus-pre-reset-$STAMP
PY="runuser -u $USER_ -- env PYTHONPATH=$APP/backend $APP/.venv/bin/python -m ng.ops.reset_installation"
log() { echo "[$(date -u +%H:%M:%S)] $*"; }

exec 9>/home/ramin/.accountingplus-deploy.lock; flock -n 9 || { echo "a deployment holds the lock" >&2; exit 1; }
exec 8>/run/lock/accountingplus-capacity.lock; flock -n 8 || { echo "a capacity test holds the lock" >&2; exit 1; }

log "1/9 plan (nothing written)"; $PY plan > /root/reset-$STAMP-plan.json
log "2/9 verified recovery backup"; $PY backup | tee /root/reset-$STAMP-backup.json | grep -q '"ok": true' || { echo "backup not verified: nothing was changed" >&2; exit 1; }
queued=$(runuser -u postgres -- psql -At -d vpnplus_nextgen -c "SELECT count(*) FROM radius_disconnect_queue")
[ "$queued" = 0 ] || { echo "Disconnect-Requests are queued ($queued): not resetting while the agent has work" >&2; exit 1; }

log "3/9 stopping the writers (API, RADIUS agent, Telegram bot)"
systemctl stop vpnplus-nextgen-telegram vpnplus-nextgen-radius-agent vpnplus-nextgen-api
log "4/9 backups moved out of the application's reach to $ARCHIVE (root only)"
install -d -m 0700 -o root -g root "$ARCHIVE"
if [ -d $STATE/backups ]; then mv $STATE/backups "$ARCHIVE/backups"; fi
install -d -m 0700 -o $USER_ -g $USER_ $STATE/backups
cp /root/reset-$STAMP-plan.json /root/reset-$STAMP-backup.json "$ARCHIVE/"
cat > "$ARCHIVE/README" <<EOF
AccountingPlus TEST data before the reset of $STAMP (UTC). Kept for recovery only; not listed by the application.
recovery backup: $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' /root/reset-$STAMP-backup.json) (verified)
Restore: move the backup directory back under $STATE/backups and use the panel's Backups -> Restore (or the installer's restore).
Retention: delete this directory once the Owner confirms the clean installation is accepted (rm -rf $ARCHIVE).
EOF

log "5/9 database and secret store reset"; $PY run --confirm "$CONFIRM" | tee /root/reset-$STAMP-run.json
log "6/9 writers started (defaults and scheduled jobs are re-created at start)"
systemctl start vpnplus-nextgen-api; sleep 8; systemctl start vpnplus-nextgen-radius-agent vpnplus-nextgen-telegram
for i in $(seq 1 30); do curl -fsS -o /dev/null http://127.0.0.1:8080/healthz && break; sleep 2; done
log "7/9 RADIUS clients: the empty NAS list applied through the RADIUS agent"
$PY radius-clients | tee /root/reset-$STAMP-radius.json
for i in $(seq 1 30); do [ ! -e $STATE/radius-sync/request.json ] && break; sleep 2; done
log "8/9 verification"; $PY verify | tee /root/reset-$STAMP-verify.json
log "9/9 clean-state backup"; $PY backup | tee /root/reset-$STAMP-clean-backup.json
log "done; pre-reset data: $ARCHIVE"
