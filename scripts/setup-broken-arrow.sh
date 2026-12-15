#!/usr/bin/env bash
# Run explicitly on Proxmox, from reviewed release source. Does not arm or isolate.
set -Eeuo pipefail
[[ $EUID == 0 && $# == 2 ]] || { echo 'Usage: bash scripts/setup-broken-arrow.sh CTID PRIVATE_LAN_CIDR' >&2; exit 2; }
HERE="$(cd "$(dirname "$0")/.." && pwd)"
CTID=$1
[[ $CTID =~ ^[1-9][0-9]{2,8}$ ]] || exit 2
test -x /usr/sbin/nft
pct exec "$CTID" -- test -r /opt/server-status/netsec_domain_analysis.py
install -d -o root -g root -m 0700 /etc/netsec-broken-arrow
# Never overwrite an existing configuration or recovery code.
install -o root -g root -m 0755 "$HERE/scripts/netsec-broken-arrow.py" /usr/local/sbin/netsec-broken-arrow
if [[ ! -e /etc/netsec-broken-arrow/config.json ]]; then
 /usr/local/sbin/netsec-broken-arrow init --ctid "$CTID" --lan "$2"
fi
cat > /etc/systemd/system/netsec-broken-arrow-boot.service <<'UNIT'
[Unit]
Description=Restore latched BROKEN ARROW containment before networking
DefaultDependencies=no
After=local-fs.target
Before=network-pre.target networking.service pve-guests.service
Wants=network-pre.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/netsec-broken-arrow boot
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
UNIT
cat > /etc/systemd/system/netsec-broken-arrow.service <<'UNIT'
[Unit]
Description=Evaluate BROKEN ARROW request against independent host evidence
After=netsec-broken-arrow-boot.service pve-guests.service
[Service]
Type=oneshot
UMask=0077
ExecStart=/usr/local/sbin/netsec-broken-arrow poll
TimeoutStartSec=180
UNIT
cat > /etc/systemd/system/netsec-broken-arrow.timer <<'UNIT'
[Unit]
Description=Poll BROKEN ARROW containment state
[Timer]
OnBootSec=90s
OnUnitInactiveSec=30s
AccuracySec=5s
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable netsec-broken-arrow-boot.service
systemctl enable --now netsec-broken-arrow.timer
systemctl start netsec-broken-arrow.service
echo 'BROKEN ARROW initialized in simulation mode on first installation. No automatic arming.'
