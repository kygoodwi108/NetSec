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

## v1.7.6 traffic processing and performance

NetSec's dashboard uses a derived SQLite index at
`/var/lib/server-status/log-index-v176.sqlite` (in the existing statusdash-owned
state directory). It inherits the storage backing that directory: on Proxmox,
check `pct config <CTID>` and the storage mapping to confirm it is on the intended
NVMe. The index is not a separate retention system, and the source log globs
and bounded active/gzip log views remain authoritative.

- Unchanged log files and immutable archives are reused across restarts.
- Normal appends parse only new complete records. Rotation, truncation, or a
  changed same-size file triggers a rebuild; a hashed checkpoint detects common
  copy-truncate/rewrite cases. No raw log lines, query strings or headers are
  stored. The index file is private to the service account.
- Removed log sources are pruned when a shared snapshot is requested.
- The database is bounded by a 1.5-million-row, 256-file and 512-MiB-page budget.
  SQLite WAL/shared-memory files can temporarily add disk use. Index errors or
  capacity limits cause fallback to the original bounded reader and are visible
  in the diagnostics, not fabricated empty traffic. Existing gzip/active-tail
  coverage limits remain.
- All periods and scopes share one snapshot calculation; historical and
  connection analytics rebuild only when requested (including Jimmy's scheduled
  requests). CrowdSec, enforcement health, host collectors, live service checks,
  and containment remain independent of dashboard refreshes.

Server Health shows the process's mean utilization of one logical CPU (not
container-wide utilization), index hits, append updates, full rebuilds, fallback
reads, last index error, GeoIP cache, and component timings. CPU totals for shared
snapshots/connection analytics include any index work performed within them,
so the component totals must not be added. Counters reset at service restart;
the index persists. First run is a cold index build and is not representative
of warm performance.

Inspect the same diagnostics from the Proxmox shell:
```bash
pct exec <CTID> -- cat /var/lib/server-status/health-runtime.json
```

The index is disposable. If corruption persists, stop only the dashboard
service, move the index and its `-wal` and `-shm` companions aside as a set,
and start the dashboard again; leave logs and CrowdSec state intact. NetSec
rebuilds the index on the next status request.

## v1.7.8 deterministic readiness and disk comparison

Kernel taint is decoded by bit rather than treated as a generic failure. For example, 12289 sets P (proprietary), O (out-of-tree) and E (unsigned); it does not set F (forced loading) or fault/warning flags. Module identity and provenance require separate evidence. Current fault flags or severe events remain red; other review-worthy flags can be amber. Host readiness severity stays independent of Jimmy's advisory severity. See [Linux kernel taint documentation](https://docs.kernel.org/admin-guide/tainted-kernels.html).

NVMe unsafe-shutdown, error-log and media-error counts, plus ATA CRC and reallocation raw counts, are cumulative. An unsupported or first sample does not establish when errors occurred. Collector revision 3 retains private drive identity on the host only and compares unique matching drives over adjacent samples no more than 30 minutes apart. Only monotonic increases are reported as observed changes within that interval; resets, missing counters, replacements and gaps are not treated as zero. Old collectors continue to show lifetime totals with unknown timing. Critical SMART status is still red, and recorded media or pending errors remain findings.

After updating the LXC, use the verified versioned release source on the host and run the existing reviewed setup: `bash scripts/setup-host-health.sh CTID`. This is the read-only exporter, not the containment controller. The first new sample establishes identity/baselines; the next slow sample approximately 15 minutes later can establish a trend. No host firewall, disk settings, or guest configuration are altered.
