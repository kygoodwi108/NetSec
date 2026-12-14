# Host Security log coverage (1.5.1)

The existing UFW/SSH collector remains compatible. Upgrade the application
first, then rerun the reviewed host setup to install the expanded collector.
It uses the existing host timer and root-only pct transfer. No firewall,
SSH, audit rules, journald retention, service policy or guest privileges change.

| Source | Supported sample |
| --- | --- |
| Nginx access/error logs | Existing HTTP traffic, error classifications, bouncer denials |
| CrowdSec | Existing alert and enforcement exports |
| Host UFW and OpenSSH | Existing UFW BLOCK and SSH Failed/Accepted events |
| pvedaemon/pveproxy/pvescheduler journal | Authentication outcomes, task starts and endings |
| /var/log/pveproxy/access.log | HTTP 401/403, 5xx, 2xx API write/ticket responses; raw paths and credentials excluded |
| /var/log/pve-firewall.log | Logged DROP/REJECT records, source/destination/port |
| sudo, su, login and account utility journal | Selected privilege/auth/account events |
| Kernel journal | AppArmor denials, OOM, I/O/filesystem, hardware and GPU fault patterns |
| /var/log/audit/audit.log | Selected AVC denials, failed auth and successful audit config changes |
| Fixed host service units | Error/failed-state indicators for security, management, backup services |
| NetSec LXC service journal | Error/failed-state indicators for selected dashboard/AI/update and CrowdSec/security services |
| dpkg.log | Selected install/upgrade/remove actions, no package name or version exported |
| PID 1, journald and kernel journal | Boot/shutdown markers and selected logging suppression/loss warnings |

A missing audit/firewall file is NOT PRESENT, not proof of disabled logging or
zero events. Successful journal reads can be quiet without proving that a
service is configured. Native firewall formats and audit rules vary; only the
documented recognized patterns are supported. Journal query caps are 2,500
matching records per stream; active and immediately previous uncompressed
files are limited to a 2 MB tail each. Other rotations, forwarded syslog and
other nodes/guests are not included. A bounded tail is explicitly marked
partial. Different streams can contain records from the same incident. A 2xx API write response does not prove a configuration change; a ticket response can be a renewal rather than a fresh login. Package records do not prove transaction completion. Boot markers are not an uptime inventory.

No raw message, account name, API URL, command, token, SSH key or credential is
exported. The bounded IPs, timestamps, event classes and fixed service/task
labels are visible only via the authenticated host API; Jimmy receives a
small structured summary through the configured model provider. Remote model
use may transmit that evidence. The host retains its own existing logs.

The GUI includes source status, 24h and 15m event counts, latest events with
a class/IP/service search, top IPs and a Jimmy prompt. Counts are sampled
records, not unique incidents. Recent review thresholds are advisory.

## Installation and live verification

After updating the NetSec CT to 1.5.1, on the Proxmox host use the new release
source (not the previously installed 1.5.0 source):

    bash scripts/setup-host-firewall.sh 108
    journalctl -u netsec-host-firewall.service -n 30 --no-pager

For optional MacBook transfer, verify the release ZIP against its published
SHA-256 manifest, then scp the ZIP to root@PROXMOX_IP:/root/, extract it and
run the same host setup. The script transfers structured data using pct;
no manual guest file transfer is necessary after the LXC app auto-update.

Compare real events to the host journal and fixed log files, inspect the
coverage table, verify the unauthenticated /api/integrations/host-security
endpoint returns 403, and inspect Jimmy's evidence. No live integration test
is implied by passing synthetic CI.

## Explicit remaining gaps

Other LXC/VM application and OS logs, router/firewall edge logs, VPN provider
logs, raw nftables rules without matching logged events, full auditd syscall
coverage, Proxmox task archive/complete API audit, separate backup server
logs, SMART/ZFS pool health metrics, external immutable retention and
file-integrity/EDR monitoring remain separate integrations. NetSec is not
a complete SIEM or forensic record. Do not automatically enable noisy audit
rules or logging, expose management ports, or grant host journal access to
guests to fill those gaps.
