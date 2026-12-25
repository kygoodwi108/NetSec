# v1.7.8 — Containment clarity and calibrated infrastructure evidence

- Separate live host latch/mode, rule verification, fresh guest advisory, and last host-evaluated request age/decision. Stale host telemetry is explicitly last-known; conflicting latch/rule state requires verification. No host containment code or actuation gates changed.
- Decode Linux kernel taint bits deterministically; module provenance (P/O/E) does not imply a force load or fault. Preserve actual fault/warning severity. Jimmy's infrastructure severity is deterministic host readiness; model severity remains a separately labeled advisory.
- Label drive lifetime counters and missing comparison coverage. Optional host health collector revision 3 compares bounded consecutive same-drive samples, detects counter resets, and exposes increments without exporting private drive fingerprints. Critical SMART failures and existing media/pending errors still produce findings.
- Distinguish ordinary running-guest backup locks from failed tasks, require verified advisory applicability, and keep hardware faults separate from intrusion. Add regression and mobile/desktop browser checks.
- Container auto-update provides the status/assessment changes immediately. Run the reviewed host health setup separately for new disk comparisons (initial baseline, subsequent slow sample about 15 minutes later); existing exports remain supported. No Broken Arrow host update or arming is needed.

# v1.7.7 — Production-safe validation and index reliability

- Isolate Jimmy notification tests from the live enforcement-health export during unattended updates. Retain the release test gate; cover independent defense failure/recovery, suppression, and delivery retry.
- Close GeoIP test fixture database handles explicitly (Python 3.13 warnings); close Jimmy workspace connections even when schema setup fails.
- Reuse the synchronized log-index connection for the WAL read snapshot instead of opening a second connection per source. Fall back to the bounded source reader only before any indexed rows have been emitted.
- Validate releases on Python 3.11 and 3.13. Preserve v1.7.6 indexing, scope and history behavior; no change to access controls, firewall rules, CrowdSec decisions, or stored operator data.
- Existing v1.7.5 installations can update directly to v1.7.7 via the verified auto-updater; no manual host collector reinstall is required for this patch.

# v1.7.6 — Incremental traffic index and CPU efficiency

- Store sanitized bounded Nginx log records in a persistent SQLite index in NetSec's existing state directory. Reuse immutable files between restarts and parse only complete new lines on normal append; rebuild on rotation, truncation or detected rewrite.
- Build all four rolling analysis periods and both friendly/unknown scopes from one traversal and disjoint age bands. Preserve the existing per-period and historical coverage semantics.
- Stop unsolicited dashboard and connection analysis scans; requests trigger single-flight shared snapshots with bounded stale responses. Service/defense monitoring and Jimmy's independent timers remain enabled as configured.
- Cache offline GeoIP lookups with bounded memory and database replacement detection. Add process CPU, ingestion, snapshot, connection, cache and index diagnostics to Server Health.
- Keep the derived index bounded (1.5 million records, 256 files and 512 MiB database pages by default); when unavailable or at capacity, retain the original bounded source reads and count fallbacks.
- No change to firewall rules, CrowdSec decisions, Broken Arrow controllers, authentication or operator configuration. Initial index construction can take longer; normal benefits depend on live log volume and storage.

# v1.7.5 — Signal-first investigations and independent defense health

- Click an IP in traffic/security views to open a focused investigation drawer: request trajectory, HTTP outcomes, filtered/paginated request history, host/firewall and CrowdSec evidence, and a short on-demand Jimmy assessment. No tab navigation required.
- Prioritize source and status tables, collapse secondary reports and technical details, and keep the near-black design consistent.
- Monitor CrowdSec engine, relay and bouncer synchronization independently of Jimmy, with explicit red/amber/green/unknown health, last pull, transition history, observed failure intervals, and optional independent failure/recovery push.
- Let the local model choose a bounded evidence lookup (service lifecycle, file index, topology, IP, enforcement or operator advisory catalogue). No shell or arbitrary filesystem access; retain evidence provenance and configured context.
- Replace the hardcoded dated CVE list with an optional current operator-supplied watchlist. Distinguish historical failures, current availability, and actual proof of enforcement; do not assume an inactive oneshot service failed.
- Enhance the opt-in Proxmox inventory with service type/result/dependencies, running-LXC unit state and Nginx build/module metadata. Reinstall the host collector separately to enable the expanded fields.

# v1.7.4 — Investigation workspace and neutral dark theme

- Consistent near-black and neutral charcoal desktop/mobile surfaces; semantic severity accents, compact live summaries, expandable reports and historical findings.
- Start a new Jimmy conversation without deleting retained audit history; discard in-flight replies from previous conversations.
- Separate recent log activity from historical samples and unverified coverage; report evidence age and avoid inferring a service from its port.
- Reduce repeated log scans and slow navigation using independent window caches, background refresh, bounded recent rows and cancellation of superseded status requests.
- Optional root-managed host/LXC investigation inventory for local models, including configuration topology, package revisions, service status and bounded path discovery. No arbitrary shell, secret access, host mounts or emergency-recovery access. See docs/INVESTIGATION.md.

# v1.7.3 — Jimmy authentication and command-centre palette

- Preserve the configured assistant API key throughout all five independent domain calls and command synthesis; show safe HTTP status codes on failures.
- Reconcile remaining legacy navy-blue CSS and mobile table, navigation and offline surfaces with the olive/charcoal theme; retain semantic warning and error colours.
- Regression coverage for six-call credential propagation and HTTP error privacy.

# v1.7.1 — Infrastructure mobile and telemetry refinement

## 1.7.2

- Shared analysis period (1h, 24h, 7d, 14d) for traffic, sources, request history and Jimmy domain refresh.
- Period-specific caching and assessment labels; operational status remains live.

- Responsive resource cards and utilization meters for host, GPU, guest and drive inventory; expandable technical details, responsive tables, and labeled telemetry coverage.
- Plot actual memory, CPU and temperature histories including singleton points and gaps; preserve previous history.
- Explicit missing collector messages and server-provided release label with live footer refresh.
- Host collector revision 2: initial CPU baseline, bounded temperature history, SATA command/link warnings and drive mapping, EXT4 mount-protection warnings, SMART diagnostics. Requires reviewed host exporter update.

# v1.7.0 — BROKEN ARROW / Domain Intelligence

- Separate Defense, Infrastructure, Services, Intelligence and Investigations model calls, followed by a summary-only command synthesis. Failures remain explicit.
- Optional root-managed simulation and containment controller; independently verified evidence is required for autonomous activation. Local code-gated restoration, persistent latch, separate IPv4 LAN and bridge filtering, and read-only status.
- No offensive operations, automated arming or firewall changes by the LXC updater.

# v1.6.1 — Installer compatibility hotfix

- Accept stable v1.x versions in both installers instead of hard-coded minor release gates.
- Execute a non-mutating release preflight in CI and during downloaded release validation; test accepted and rejected version strings against the real installer.

# v1.6.0 — Infrastructure Intelligence and Operational Overview

- Graphical opening dashboard, seven consolidated functional workspaces and legacy deep links.
- Shared host and patch telemetry, with detailed panels outside the overview.

- Dedicated Server Health page and scheduled evidence-based infrastructure assessment.
- Root-owned bounded host health history and read-only probes, opt-in host setup.
- Restrained command-centre palette, flat panels and mobile navigation.
- Authenticated health API, cache and API timing counters.

## v1.5.4 — Dashboard responsiveness

- Background dashboard and connection snapshot warming, bounded parsed-log reuse, linear-time log tails, private static-asset ETags, duplicate refresh suppression and on-demand tab loading. Security telemetry remains no-store; cached dashboard samples are labelled. No storage migration.

## v1.5.3 — Provider-managed model context

- Remove Jimmy's fixed 16,384-token override on interactive and retry requests. Context follows the paired Open WebUI model or provider default, consistent with scheduled and source analysis.
- Keep existing output limits and bounded telemetry. No model or host changes; no extra context lookup round trips. Add request-level regression coverage.

## v1.4.4 — PatchMon Command Hub

- Show authenticated host inventory, pending updates, reboot needs and agent reporting in Command Hub and Jimmy. Preserve the standalone hotfix credentials and proxy endpoint during upgrade.

## v1.4.3 — Service status stability hotfix (same release line)

- Keep fresh Homepage service-status snapshots in a bounded memory fallback for intermittent missing or invalid `status.json`. Fallback data is always marked stale; it is not presented as live service health.
- Preserve the Homepage source when its feed fails and no direct checks exist; show an explicit feed-unavailable message instead of "No services configured."
- Prefer configured direct checks when the Homepage feed is stale, retaining the existing fresh-feed behavior.
- Add focused service-status regressions; no changes to the independent Homepage producer or to host Nginx.

## v1.4.3 — Proxmox host GeoIP policy and manual patch reconciliation

- Packaged the previously manual host-side GeoIP2 HTTPS guard as an **opt-in**
  Proxmox utility. Default country allowlist is CA,US (to accommodate common
  Safari Private Relay US egress); local TCP peers remain allowed.
- Supports safe migration of an existing 2026 Canada-only guard without
  reinstalling or duplicating HTTPS server blocks. Includes a five-minute
  rollback for country-list edits and retention of original Nginx backups.
- Corrected the Debian 13 `mmdb-bin` package name and rotated stale
  `backup` directories safely. Added optional host-only monthly GeoIP
  database refresh service/timer, independent of the LXC update timer.
- Fixed the fresh Proxmox installer hardcoded 1.4.0 guard and a backup
  directory shell suffix. Added host GeoIP regression tests.
- Reconciled previous manual patches (chat UI, historical incident logic,
  Homepage, GeoIP, PatchMon, existing Nginx/CrowdSec host config) in
  `docs/MANUAL_PATCH_AUDIT_2026-11.md`.
- Does not automatically alter host Nginx, router/NAT, SSH, CrowdSec, or
  Transmission peer/VPN routing during any LXC upgrade.

## v1.1.1 — Phone-first interface (mobile UI feature release)

- Added a dedicated phone layout at widths up to 760px, keeping the existing desktop dashboard unchanged.
- Added a fixed, accessible five-item mobile navigation bar: Home, Jimmy, IPs, Events, More (Traffic, Source Intelligence). Existing dashboard routing, authenticated actions and back/forward links are reused.
- Added a read-only mobile quick overview of traffic signal, service-monitor status, 24-hour requests and authorization denials, mirroring existing server-derived telemetry without inventing new security conclusions.
- Transformed major source/connection/event tables into narrow-screen labeled cards while preserving their order, content and operator actions; kept specialized advanced tables scrollable.
- Enlarged mobile touch controls and forms, prevented iOS text-field auto-zoom, improved Jimmy chat and notification setup ergonomics, respected screen safe areas and reduced-motion preferences.
- No API, CrowdSec, AI, push identity or database schema changes. Includes offline tests and browser viewport smoke tests; physical-device review remains recommended.

## v1.1.0 — Jimmy Analyst workspace, PWA, Web Push (release candidate)

- Moved full evidence-calibrated Jimmy assessment to a separate **Jimmy Analyst** tab, preserving the Command Hub's live overview and brief analyst severity summary.
- Added authenticated assessment-ID-linked Ask Jimmy conversations; durable, bounded local SQLite history and read-only, cited/timestamped evidence context. No arbitrary tool calls, shell commands or AI bans.
- Added operator feedback (confirm, expected, own-IP, disagree, maintenance), audit timestamps, expiry and safe reuse in subsequent AI model prompts; deterministic severity is **not** overridden by operator assertions.
- Added mobile PWA manifest/icons with generic offline fallback. No authentication data, logs or model replies are cached by service worker.
- Added optional pywebpush backend with private rotating VAPID identity, validated browser subscriptions, red incident deduplication, acknowledgement, quiet hours, optional one-time escalation and a delivery test.
- Updated built-in HTTP/TCP monitoring to feed Jimmy's freshness checks (not just the former homepage feed).
- Improved first-run service monitor instructions and final configuration summary; explicit warning when none configured. Retains first-boot DNS/umask, GeoIP, AI test and optional host bouncer setup fixes from 1.0.2.
- Added new unit tests and a local HTTP smoke test. **Live Proxmox host-bouncer cutover and real-device Web Push delivery remain unverified.**

## v1.0.2 installer refinement (release candidate)

- Fixed unprivileged Debian APT DNS failure during Proxmox LXC creation: container-creation umask is 0022 only in a subshell, and `_apt` DNS readiness is verified before strict/retried APT updates.
- Automatic offline DB-IP country database initialization and monthly refresh timer; download failures are reported without falsely marking GeoIP ready.
- Portable generic HTTP(S) and TCP endpoint checks configure directly in the wizard. No dependency on an author's homepage; the old homepage integration remains optional.
- Opt-in CrowdSec Nginx bouncer registration or explicit host-wide cutover (defaults to no change). Retains backup and rollback, refuses unexpected override configs, does not claim enforcement before a verified test.
- Added optional one-shot AI provider test, host-specific diagnostics, provider-family guard against local model names on OpenAI, and regression tests.

# Changelog

Version history is intentionally renumbered for the consolidated, future public Git repository.

## v1.0.2 — Candidate: first-time onboarding (not yet live host validated)
- Added interactive Proxmox host installer with configurable private static IP/CIDR, gateway, DNS, storage, independent hostname, and optional HTTPS + Nginx Basic Auth.
- Added choice of operator-owned OpenAI API key or local Open WebUI/Ollama key, model and an assistant display name. No credentials are bundled.
- Added OpenAI Chat Completions transport adapter, retaining legacy Open WebUI settings; local model compatibility is preserved.
- Added staging-safe CrowdSec detector-only setup; no production host bouncer or automatic-ban activation.
- Added from-scratch installation, privacy and billing documentation; tests cover provider request mapping and safe naming.
- New first-run wizard has **not** been validated end-to-end on a Proxmox host. Test in a new LXC; v1.0.1 remains the validated baseline.

## v1.0.1 — 2026-11-20 — Consolidated source release
- First complete **personal-feature** source distribution reconstructed from the legacy dashboard upgrade chain (through internal 3.8.5); does **not** require replaying the earlier patch ZIPs.
- Includes Nginx analytics, CrowdSec evidence/exports, Source Intelligence Hub, AI advisory source labels, manual labels, read-only Jimmy diagnostics, operator-authenticated ban queue, and evidence-calibrated JSON assessment path.
- Consolidates Debian LXC install scripts, systemd units, example configs, tests, security and migration docs, plus Git-ready source layout.
- Replaces hard-coded personal proxy hostname with operator-specific `/etc/netsec-proxy-auth.json`. Advisory email link configurable with `NETSEC_PUBLIC_URL`.
- Existing detailed Jimmy assessment remains in its current UI location. **PWA, chat, feedback loop and phone push notifications have not been built.** They are in `docs/ROADMAP.md`.
- **Distribution caveat:** recreated from supplied archives and staged build sources, not exported from the running server. Installed environment differences must be reconciled before an upgrade.

## Legacy development line (historical; not current semantic version numbers)
- 3.8.5: token-free authenticated operator actions and evidence-calibrated assessment (3.8.4 preflight fix).
- 3.8.3: opt-in authorized multi-path deterministic probes.
- 3.8.2: separated application token header from HTTP Basic Auth.
- 3.8.1: first auth hotfix with overly narrow patch precondition (superseded).
- 3.8: proactive advisory source classification and full manual source labeling.
- 3.7.1: AI JSON resilience; 3.7: deterministic evidence-led investigation.
- 3.6: manual ban worker and diagnostics; 3.5: Command Hub; 3.4: Jimmy context.
- 3.3: homepage bridge; 3.2: AI/manual refresh reliability; 3.1: incident evidence; 3: Source Intelligence; 2: core dashboard.

## Semantic versioning rule from here
- `MAJOR`: incompatible migrations, `MINOR`: backwards-compatible functionality, `PATCH`: fixes and packaging improvements.
- Next feature changes after 1.1.0 use a new SemVer release; do not silently modify a published tag.
