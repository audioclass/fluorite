# Requirements

## Purpose
A native, lightweight Windows alternative to GlassWire: live throughput and historical graphs, per-application network visibility, and simple, reliable filtering. Prioritize measurable correctness and resource consumption over UI polish.

## Product goals
- Windows x64; native Rust service and lightweight tray/prompt and interface. The main window must release its memory when closed. No permanently running embedded browser.
- Targets (not claims): combined steady-state service + tray <50 MiB working set, <1% total-machine CPU during idle, bounded growth over multi-day operation. Report private bytes, private working set, shared/kernel allocations separately where measurable; show active workload and peak figures too.
- Accurate per-application TCP/UDP send/receive totals and endpoint metadata for IPv4/IPv6. Attribute using event payload PID and verified process lifetime, not blindly reused PID or ETW header PID. Unknown attribution and incomplete intervals must remain explicit. Retransmission, loopback, VPN, LAN and NIC overhead semantics must be documented before promising billing-grade traffic totals.
- Bounded queues, explicit loss counters, local-only storage and configurable retention/cleanup. No network payload logging, no telemetry, account requirement, subscriptions, or cloud service.
- Use Windows-supported filtering (WFP or Windows Firewall API), no custom driver. Preserve Windows Defender Firewall, Memory Integrity, and other providers' rules. Clear rule scope and ownership; remove only owned rules on uninstall. Document fail-open/closed behavior and first-connection retry for any ask-to-connect flow; do not imply a blocked request is held in a kernel queue.
- Live upload/download graphs, history, searchable applications/connections, easy per-app block/allow, optional prompts, tray controls. Reliable accessibility and understandable failures.
- Firewall source of truth: show existing Windows local and effective rules with their actual origin and scope. Let the operator directly edit eligible local rules without a separate adoption step; don't overwrite unrelated rules or invent a conflicting permit. Central/protected rules are clearly read-only.
- **Effective rule status / supersedence (required UI acceptance):** distinguish Active, Partially overridden, Superseded, Disabled, and Unknown/conditional when reliable effective evaluation is unavailable. Label a rule Superseded only when its entire applicable scope is demonstrably overridden. If only overlapping destinations, ports, profiles, interfaces or directions are overridden, show Partially overridden rather than hide the still-effective scope. Selecting the status must identify the conflicting rule(s), their origins, matching scope and why precedence applies; distinguish inferred overlap from observed connection decisions. Never claim an app is globally allowed merely because an allow rule is enabled. Include tests for full and partial overlap, disjoint profiles/directions, external denies, GPO/read-only policy and ambiguous effective state.
- Optional Ask to Connect: preserve existing rule behavior and known apps as the starting baseline, prompt for newly encountered apps, retain enforcing decisions across broker crash/reboot, and provide a trustworthy disable/recovery path. An approval must not override independent existing deny rules. Direction-specific rules, profiles and explicit changes use real native policy.
- Conventional Windows setup wizard and Apps & Features uninstall, no user PowerShell or relaxed execution policy. Explicitly reviewed privilege elevation, automatic services, optional standard-user tray startup, exact owned-rule cleanup, and explicit history retention/removal. Refined packaging and rollback must be tested before release.
- Apache-2.0; original implementation from documented platform APIs and appropriately licensed dependencies. No third-party code/art copied from proprietary or noncommercial products.

## Delivery order
1. Measure installed GlassWire, then prove a bounded native ETW collector with controlled traffic, resource measurements and loss reporting. Begin with a PID-level diagnostic; process identity and general-workload accuracy are required before using app totals in a product.
2. Separate collection from presentation; local SQLite aggregation, identity and retention. No persistent service until permission boundaries and error handling are verified.
3. Native Windows firewall integration, VM install/uninstall, rule ownership and rollback validation. Never disable the system firewall.
4. Native UI and tray, with real resource benchmarks.
5. Daily-driver validation on a physical Windows workstation; keep prior protection available until qualified. No selection of a new framework based only on mockups.

## Non-goals
AV replacement, VPN, custom kernel driver, packet capture or decryption, system-wide hardware dashboard.

## Visual direction (owner-approved)
- Clean, modern and self-evident; informed by GlassWire but not a copy. Use a restrained dark slate surface, spacious layout, fluorite-inspired violet/teal accents, readable typography and explicit status. The primary navigation should be concise, with Traffic, Firewall and Settings immediately apparent. Charts, app totals and block/allow actions should be easy to understand at a glance. No decorative clutter or artificial progress; visibly distinguish demo, stale, unavailable and incomplete data.
- Keep the native graphical window in a separate process that exits when closed. The tray and collector remain lightweight independently. Qualify actual idle/active memory and CPU, responsiveness, graph accuracy, accessibility, DPI and window resizing before calling the UI production-ready.


- Live graph acceptance: verified one-second publication under steady capture, smooth scrolling and optional display-only smoothing that preserves exact raw values, totals and missing-data gaps. The three-second ETW lateness safety allowance remains explicit. Present current throughput prominently alongside interval totals, visual traffic shares, and readable application-first firewall navigation. Foreground-only visual allocations may grow modestly; keep background memory bounded.

- Keep application navigation continuously scrollable and searchable, exact-path stable (no arbitrary page boundaries), with bounded visible-row sampling and truthful recent-traffic vs unknown/verified no-attributed-traffic filtering rather than guessed running/closed status. Show friendly local PE metadata and icons when available. Destinations and app usage totals must conserve measured bytes and coverage with explicit unlisted/unknown data. The fast all-app observed view may poll at 250ms while visible; event delivery latency is distinct from polling, and provisional observations remain separate from verified history.
