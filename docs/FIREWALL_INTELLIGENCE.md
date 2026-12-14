# NetSec 1.5.0 host firewall intelligence

The optional host collector reads logged UFW BLOCK records and OpenSSH
Failed/Accepted authentication messages from the Proxmox system journal. It
does not enable UFW logging, alter any firewall rule, enable SSH, add a port,
or mount the host journal into the container. The one-minute host systemd
timer exports only structured time, IP, protocol, destination port and event
class using pct; no raw message, username, SSH key or command is exported.

## Existing LXC or fresh install

Install/upgrade NetSec 1.5.0 first. On the Proxmox host, from the verified
release source directory:

    bash scripts/setup-host-firewall.sh 108
    systemctl status netsec-host-firewall.timer
    journalctl -u netsec-host-firewall.service -n 20 --no-pager

Replace 108 with your actual NetSec LXC ID. One host collector targets one
running CT. The service is deliberately not installed by the LXC auto-updater.
For staging, choose the test CT and rerun the setup for production after
verification. The setup replaces the previous host collector target, if any.

Transfer the verified source from your workstation if needed:

    scp netsec-v1.5.0-source.zip root@PROXMOX_IP:/root/
    ssh root@PROXMOX_IP
    unzip /root/netsec-v1.5.0-source.zip -d /root/netsec-v150
    cd /root/netsec-v150/netsec-v1.5.0
    bash ci/check.sh
    bash scripts/setup-host-firewall.sh 108

For an LXC not yet updated, use the existing auto-updater or the documented
manual upgrade flow in INSTALL_FROM_SCRATCH.md. Do not run the host setup
inside an LXC.

## Interpretation and privacy

Command Hub shows a separate authenticated firewall panel, recent event
samples, top destination ports, repeated SSH failures, scan-like groups
(at least eight distinct destination ports from a source to the same
destination/protocol within 15 minutes), and IP overlaps with bounded
Nginx top-source/CrowdSec alert samples. Five SSH failures from one IP
within 15 minutes is a review heuristic, not proof of brute force.
Accepted authentication may be legitimate; it is not proof of compromise.
IP overlap does not prove identity or session correlation.

The last 24 hours are sampled, at most 12,000 matching records per stream;
journal retention and kernel UFW rate-limiting may reduce coverage.
The collector reports each stream independently; missing or stale exports
are not zero events. The most recent 100 events and top 30 sources are
displayed. No host event is forwarded directly to a model; Jimmy receives
a bounded structured summary via the configured model provider, which may
be remote. Enable the collector only if that evidence handling is acceptable.
Raw journal contents and SSH usernames are not retained by NetSec.
This is not packet capture, full firewall auditing, VPN auditing or EDR.

## Verify and disable

Check that real host events appear in the dashboard, compare a sample to
journalctl, and ensure an unauthenticated direct request to
/api/integrations/firewall returns 403. Do not generate artificial attack
traffic. A fresh export does not establish UFW logging completeness.
Stop collection and optionally remove the sanitized copy:

    systemctl disable --now netsec-host-firewall.timer
    systemctl stop netsec-host-firewall.service
    pct exec 108 -- rm -f /etc/netsec-firewall/latest.json

The application remains available. No firewall changes require rollback.
