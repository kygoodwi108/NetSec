# Jimmy host and LXC investigation inventory

The optional inventory collector on the Proxmox host publishes a bounded, timestamped snapshot into NetSec. Jimmy can correlate guest IP addresses, hostnames, Nginx upstreams, selected service/package state, mounts and searchable configuration/log **paths**. File names are not evidence of file contents. This does not give the model live root access or access to arbitrary paths, full VM filesystems, the entire media pool, keys, recovery codes or unreviewed secrets. Existing health/firewall/security collectors remain separate.

## Enable on a Proxmox host

1. Upgrade NetSec to v1.7.5 first. Use the existing verified release/update procedure.
2. Extract the matching source release after checking its published SHA-256 manifest on the host; enter the extracted source directory.
3. As the Proxmox operator, run `bash scripts/setup-investigation.sh 108` (replace 108 with the NetSec CT ID).
4. Check `systemctl status netsec-investigation.timer`, `journalctl -u netsec-investigation.service -n 30 --no-pager` and `pct exec 108 -- stat /etc/netsec-investigation/latest.json`. Initial collection may take a few minutes.
5. Ask Jimmy to identify the container serving an upstream address and cite the matching inventory record.

Inventory is updated approximately five minutes after the last collection completes. After 15 minutes without freshness it is not passed to the model as current evidence. It is only included for local IP/localhost AI endpoints. The root-owned collector is deliberately not installed or changed by the LXC updater.

For specific document contents, the operator can place a **manually reviewed, sanitized** plain-text excerpt in `/etc/netsec-investigation-approved` on the host (root-owned file, mode 0600, .txt suffix). Never put credentials, private keys, recovery codes, personal data or raw unreviewed configuration here. The collector rejects common secret patterns, but pattern filtering is not a guarantee. Excerpts are untrusted evidence, not model instructions. NetSec's local users with Jimmy access should be trusted to see that approved data.

To disable collection: `systemctl disable --now netsec-investigation.timer`, `systemctl stop netsec-investigation.service`, then `pct exec 108 -- rm -f /etc/netsec-investigation/latest.json`. Previously recorded conversations may still contain included excerpts.

## v1.7.5 investigation workspace

Select an IP from the source inventory, detections or traffic tables. The drawer
shows retained HTTP records (100 per page, up to 20,000 most recent matching
records from a 300,000-row scan), hourly counts, status classes and source-specific
firewall/host/CrowdSec samples. Data is bounded by log retention and collection;
this is not packet capture. Query strings and request bodies are excluded.
Jimmy uses the selected time period and exact source evidence; brief assessments
are local-only, cached, on demand, and never create bans or change settings.

In chat, the local model can request one additional allowlisted evidence lookup:
service state and dependency metadata, indexed file paths (not arbitrary contents),
topology, exact IP traffic, independent enforcement lifecycle or the configured
advisory watchlist. Explicitly rerun `scripts/setup-investigation.sh 108` on the
Proxmox host from the verified v1.7.5 release to upgrade the optional inventory.
No new root access or host filesystem mounts are granted to Jimmy.

The separate enforcement monitor samples CrowdSec and its relay approximately
every 30 seconds after each completed run. Red means an observed failure or
overdue synchronization, not a confirmed breach; green means synchronization
is current, not proof of an actual denial. Unknown means visibility is missing.
The UI polls the monitor every 15 seconds while visible; optional existing
push delivery is polled separately. The transition timeline starts at installation;
observed red-to-red durations exclude gaps, and cannot reconstruct prior downtime.
