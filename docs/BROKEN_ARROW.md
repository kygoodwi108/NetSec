# BROKEN ARROW / emergency containment

## Architecture
The scheduled analyst performs five sequential, independent bounded requests (Defense, Infrastructure, Services, Intelligence, Investigations), then a sixth request using only compact domain outcomes. Each domain is stored as it completes; the command synthesis cannot execute commands. Existing per-source labeling remains independent. The separate legacy infrastructure timer is retired to avoid duplicate analysis. Deterministic security severity is retained independently of model opinions.

The command model may request containment through a single boolean file, never a shell command, IP, rule, or recovery instruction. The Proxmox host controller reads only a bounded fixed file. The request must be fresh and the cycle ID unique. No model report, severity, scan, software update, error or unverified alert alone can trigger isolation. Missing evidence means denial, not safety.

## Install and simulate
On Proxmox, from a reviewed, verified release, after updating the NetSec LXC:
    
    bash scripts/setup-broken-arrow.sh CTID PRIVATE_LAN_CIDR

Use the actual exact private IPv4 LAN and intended CTID. Choose a long random recovery code locally at the prompt. It is not stored in clear text or sent to Jimmy, a website, or the guest. The host stores a salted scrypt hash under root-only permissions. Do not paste the code into chat or shell history. First setup is simulation only. It starts a fixed polling timer and a boot reapplication service, not network isolation.

    netsec-broken-arrow status
    journalctl -u netsec-broken-arrow.service --no-pager

The host-health collector is separate; install it as documented in SERVER_HEALTH.md if not already installed.

## Evidence gate and current limits
An automatic real activation requires a current model request plus two independent, root-trusted detector attestations for the same incident. The controller reads /etc/netsec-broken-arrow/verified-evidence.json, written by a trusted, independently administered detector pipeline outside the guest. The contract is a JSON object with schema=1, incident_id, and events; each event has incident_id, event_id, source, kind, verified=true, and UNIX time. The source values are endpoint_integrity and network_forensics; event IDs must be distinct; accepted kinds are malicious_execution, verified_exfiltration, unauthorized_privileged_access. All evidence must be fresh (15 minutes), and cannot be replayed after restoration. The model/guest cannot write the evidence. Labels are a contract, not verification: the external detector pipeline must independently validate the underlying events. This release does not ship an EDR or packet-forensics attestor; no autonomous real activation is possible without that integration. Do not manufacture confirmations from ordinary Nginx, UFW, or CrowdSec alerts. In simulation the controller records whether a request would pass that gate. An operator can independently initiate isolation with the recovery code.

## Scope and verification
The dedicated nftables inet input/output/forward and bridge forward tables drop traffic outside the configured private IPv4 LAN (except host loopback and bridge ARP). IPv6 LAN traffic is not preserved, and DHCP/broadcast-dependent guests can lose connectivity. Existing WAN TCP sessions are not exempted. Existing UFW/CrowdSec rules are neither flushed nor weakened. This is a single-host control, not a household/router-wide kill switch, not protection against a compromised host root, and not guaranteed against SR-IOV/passthrough, alternate routes, external bridges, a LAN proxy or router re-originating traffic, or other hosts. Rule presence does not establish end-to-end isolation. The controller may not be suitable for complex VLAN/topology configurations. Do not arm before verifying actual IPv4/IPv6, routed/bridged guests, VPN, management access, upstream port forwards, and physical console access.

From the physical console during a maintenance window, after backups and a reviewed recovery procedure, the operator may explicitly test isolation:
    
    netsec-broken-arrow activate
    netsec-broken-arrow restore

Both require the code. Confirm local SSH/management and independently test inbound/outbound connectivity for each guest and protocol. Never test from the only remote access path. The active latch persists on disk and the boot service reapplies rules before ordinary networking; verify actual boot behavior on your hardware before arming, because other firewall managers and boot failures can affect enforcement. If local recovery fails, use the host physical console. No web or Jimmy recovery.

Only after validated topology and independent detectors are available:

    netsec-broken-arrow arm --verified-topology

Recovery:

    netsec-broken-arrow restore

This removes only the dedicated containment tables, records restoration and returns to simulation. No timeout or AI-driven release. Recovery code attempts are locally rate-limited. A root administrator can ultimately override host controls; the code protects the supported restore path, not against root compromise. Do not remove or disable containment services to restore connectivity. No offensive actions are supported.

## UI
The overview and Defense pages display timestamped host controller status; Jimmy shows individual domain outputs and final synthesis. Unknown and stale do not mean unlocked. The guest has no code reset or restore endpoint.

### v1.7.8 status presentation

The LXC shows the host's live (or last-known stale) latch, operating mode, reported rule status, and last host-evaluated request timestamp/decision separately. The current guest-supplied Jimmy request is advisory and expires after 300 seconds; unknown/expired request state is not proof of safety. A historical simulation decision can remain in the host status for days and does not imply a fresh trigger. The configured coverage description applies only when containment is actually applied, and loading rule tables is not an end-to-end isolation test. No host controller upgrade or recovery operation is needed for this display change.
