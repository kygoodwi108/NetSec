#!/usr/bin/env bash
# Operator-controlled, separate from the NetSec updater; no bind mounts or root access for Jimmy.
set -Eeuo pipefail
[[ $EUID == 0 && $# == 1 && $1 =~ ^[1-9][0-9]{2,8}$ ]] || { echo 'Usage: root bash scripts/setup-investigation.sh CTID' >&2; exit 2; }
CTID=$1
HERE="$(cd "$(dirname "$0")/.." && pwd)"
pct exec "$CTID" -- test -r /opt/server-status/netsec_investigation.py
pct exec "$CTID" -- getent group statusdash >/dev/null
install -d -m 0755 /usr/local/lib/netsec-investigation
install -d -m 0700 /etc/netsec-investigation-approved
install -m 0755 "$HERE/scripts/netsec-investigation-collect.py" /usr/local/lib/netsec-investigation/collect.py
cat >/etc/systemd/system/netsec-investigation.service <<UNIT
[Unit]
Description=NetSec read-only host and LXC investigation inventory
[Service]
Type=oneshot
UMask=0077
ExecStart=/usr/bin/python3 /usr/local/lib/netsec-investigation/collect.py $CTID
TimeoutStartSec=480
UNIT
cat >/etc/systemd/system/netsec-investigation.timer <<'UNIT'
[Unit]
Description=Refresh NetSec investigation inventory
[Timer]
OnBootSec=2min
OnUnitInactiveSec=5min
AccuracySec=30s
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now netsec-investigation.timer
systemctl start --no-block netsec-investigation.service
echo 'Investigation inventory enabled. No arbitrary commands, root access, or host mounts granted to the AI.'
