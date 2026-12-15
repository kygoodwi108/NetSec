# Server Health / Infrastructure Intelligence

This feature is deliberately separate from security threat severity. The dashboard is authenticated, read-only and independent of Jimmy availability. An old or incomplete export is not a healthy result.

## Install on a staged guest first

Install the reviewed app source with the existing LXC installer. On the Proxmox host, from the same reviewed source, run:

    bash scripts/setup-host-health.sh <NETSEC_CTID>
    bash scripts/setup-host-firewall.sh <NETSEC_CTID>
    journalctl -u netsec-host-health.service -n 30 --no-pager
    systemctl status netsec-host-health.timer

The LXC updater does not modify the host. Both host exporters target one CT; staging changes the existing firewall export target if that setup is rerun. Do not redirect production monitoring during a test without planning the cutover. The new health exporter has its own timer. Since v1.7.0, Jimmy's scheduled domain-analysis cycle includes Infrastructure; the legacy separate health AI timer is retired. After upgrading the app, rerun the reviewed host setup script to upgrade the collector independently.

## Coverage and interpretation

Fast host data is sampled about once a minute after each collection completes; expensive hardware, SMART, LVM, backup and firewall probes are refreshed every 15 minutes. No host firmware, firewall rule, storage, container, SSH, or router change is performed. Each fixed command has a timeout. Optional tooling missing means unavailable, not zero. The host keeps a bounded root-owned JSON baseline/history; the sanitized atomic export is readable only by the NetSec service group. No raw journal records, SMART serials, usernames, VPN keys, or task UPIDs are exported. Model analysis strips guest names, firewall rule addresses and boot IDs; existing bounded firewall/security feeds may contain IP addresses and can be transmitted to a configured cloud provider.

The kernel query matches the kernel transport across available boots rather than implicitly limiting the journal to the current boot; volatile journals cannot recover lost prior boot records. CPU utilization is derived from consecutive host /proc/stat samples on the same boot; the updated v1.7.1 collector takes a one-second initial baseline if necessary. The 15-minute history now includes bounded temperature readings from CPU/board sensors, GPUs and newly sampled drives. Older entries remain intact and do not contain fabricated temperatures. Missing sensors, stale values and sampling gaps are visible. SATA command failures and link resets are surfaced as infrastructure warnings, with sysfs ATA-to-drive mapping where available; EXT4 mount-protection warnings are not proof of filesystem corruption. Historical event records are retained for up to 30 days, bounded at 400 entries; they are not unique incidents. Configuration changes are sampled and not complete audit history. A previous severe fault stays amber for a 72-hour observation window. Faults on the current boot, D/W taint, SMART failures and down autostart guests have deterministic severity; planned maintenance can produce findings. CPU speed guidance is limited to a documented Ryzen 5700X rank-based example, not a universal hardware compatibility database. A reserved machine-check bank can be a reporting defect; hardware faults are not proof of defective CPU or of compromise. See AMD Ryzen 7 5700X product specifications and Linux kernel taint documentation.

Backups are local directory archive inventory only; file mtime is not a successful task or a restore test. Verify restoreability separately. Remote/PBS archives, bind mounts and retention requirements require additional integration. SMART is sampled; not all drives/controllers support it. Guest resource data is Proxmox inventory, not guest application logs. Existing service reachability checks, firewall/SSH event feeds and PatchMon remain available. VPN state is host interface/route presence only, not an end-to-end leak test. No external probes or synthetic attacks. NetSec API p95 is process-local computation time, not network or page load time. Cache counters reset at restart. A sanitized minute-level runtime file includes aggregate reachability, cache statistics and CrowdSec sample counts for Jimmy. Actual HTTP bouncer denials are distinct from decision counts. Routine RFC1918 IGMP to 224.0.0.1 remains in raw firewall counts and records but is separated from suspicious-source rankings. The SSH global/non-global distinction is address classification, not verified network ingress. The Infrastructure domain uses the existing provider credentials in the separate-call analysis cycle. Its model opinions do not override deterministic readiness. No automatic remediation, arbitrary commands, firmware changes or security-policy actions.

## Verification checklist

- Run bash ci/check.sh and bash ci/check-ui.sh; confirm test results.
- Verify all desktop/mobile tabs, direct #health navigation, controls and text-only rendering.
- Verify direct unauthenticated /api/integrations/server-health returns 403.
- Compare actual memory, taint, kernel journal, guest list, SMART, storage, and archive inventory against the host.
- Stop the health timer temporarily and confirm stale data is marked unknown, not green. Restore the timer.
- Compare model evidence with the dashboard; inspect assessment time and model service journal.
- Test on an isolated staging environment before publishing the stable release. Do not intentionally cause kernel faults or disable production protections.
- Stop collection using systemctl disable --now netsec-host-health.timer and systemctl stop netsec-host-health.service; remove the guest copy only if desired. Existing security collection remains unaffected.
