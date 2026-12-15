#!/usr/bin/env bash
# Explicit host-side opt-in. No changes to network, guests, storage or firmware.
set -Eeuo pipefail
[[ $EUID == 0 && $# == 1 && $1 =~ ^[1-9][0-9]{2,8}$ ]] || { echo 'Usage: root bash scripts/setup-host-health.sh CTID' >&2; exit 2; }
CTID=$1
HERE="$(cd "$(dirname "$0")/.." && pwd)"
pct exec "$CTID" -- test -r /opt/server-status/netsec_server_health.py
pct exec "$CTID" -- getent group statusdash >/dev/null
install -d -m 0755 /usr/local/lib/netsec-health
install -m 0755 "$HERE/scripts/netsec-host-health-collect.py" /usr/local/lib/netsec-health/collect.py
cat > /etc/systemd/system/netsec-host-health.service <<UNIT
[Unit]
Description=NetSec read-only host health export
[Service]
Type=oneshot
UMask=0077
ExecStart=/usr/bin/python3 /usr/local/lib/netsec-health/collect.py $CTID
TimeoutStartSec=300
UNIT
cat > /etc/systemd/system/netsec-host-health.timer <<'UNIT'
[Unit]
Description=Refresh NetSec host health evidence
[Timer]
OnBootSec=75s
OnUnitInactiveSec=60s
AccuracySec=10s
Unit=netsec-host-health.service
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now netsec-host-health.timer
systemctl start netsec-host-health.service
echo 'Host health exporter enabled. No host policy or guest settings changed.'
