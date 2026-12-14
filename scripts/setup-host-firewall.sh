#!/usr/bin/env bash
# Explicit opt-in on the Proxmox host; no firewall/SSH/network changes.
set -Eeuo pipefail
[[ $EUID == 0 && $# == 1 && $1 =~ ^[1-9][0-9]{2,8}$ ]] || { echo 'Usage: root bash scripts/setup-host-firewall.sh CTID' >&2; exit 2; }
CTID=$1
HERE="$(cd "$(dirname "$0")/.." && pwd)"
command -v pct >/dev/null
pct exec "$CTID" -- test -r /opt/server-status/netsec_firewall.py
pct exec "$CTID" -- test -r /opt/server-status/netsec_host_security.py
pct exec "$CTID" -- getent group statusdash >/dev/null
LIB=/usr/local/lib/netsec-firewall
install -d -m 0755 "$LIB"
install -m 0644 "$HERE/app/netsec_firewall.py" "$LIB/netsec_firewall.py"
install -m 0644 "$HERE/app/netsec_host_security.py" "$LIB/netsec_host_security.py"
install -m 0644 "$HERE/scripts/netsec-host-security-collect.py" "$LIB/netsec_host_security_collect.py"
install -m 0755 "$HERE/scripts/netsec-host-firewall-collect.py" "$LIB/collect.py"
cat > /etc/systemd/system/netsec-host-firewall.service <<UNIT
[Unit]
Description=NetSec bounded UFW and SSH journal export to CT ${CTID}
[Service]
Type=oneshot
UMask=0077
Environment=PYTHONDONTWRITEBYTECODE=1
ExecStart=/usr/bin/python3 /usr/local/lib/netsec-firewall/collect.py ${CTID}
TimeoutStartSec=300
UNIT
cat > /etc/systemd/system/netsec-host-firewall.timer <<'UNIT'
[Unit]
Description=Refresh NetSec sanitized host security telemetry
[Timer]
OnBootSec=45s
OnUnitInactiveSec=60s
AccuracySec=5s
Unit=netsec-host-firewall.service
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl start netsec-host-firewall.service
systemctl enable --now netsec-host-firewall.timer
echo "Host collector configured for CT $CTID; no firewall rules or SSH settings changed."
