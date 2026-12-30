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
- Apache-2.0; original implementation from documented platform APIs and appropriately licensed dependencies. No third-party code/art copied from proprietary or noncommercial products.

## Delivery order
1. Measure installed GlassWire, then prove a bounded native ETW collector with controlled traffic, resource measurements and loss reporting. Begin with a PID-level diagnostic; process identity and general-workload accuracy are required before using app totals in a product.
2. Separate collection from presentation; local SQLite aggregation, identity and retention. No persistent service until permission boundaries and error handling are verified.
3. Native Windows firewall integration, VM install/uninstall, rule ownership and rollback validation. Never disable the system firewall.
4. Native UI and tray, with real resource benchmarks.
5. Daily-driver validation on a physical Windows workstation; keep prior protection available until qualified. No selection of a new framework based only on mockups.

## Non-goals
AV replacement, VPN, custom kernel driver, packet capture or decryption, system-wide hardware dashboard.
