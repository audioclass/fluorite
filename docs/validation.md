# Validation plan

## Step 1
- Baseline the installed competitor: version, UI open vs hidden/closed where observable, separate UI and service private bytes and working set, averaged CPU over a stated window. Distinguish an idle sample from a controlled workload. Do not alter settings or disable protection to obtain the baseline.
- Start a uniquely named real-time ETW session, only own and stop that session. Never stop or commandeer an existing logger. No firewall rule, driver, service, or persistently enabled session changes. Bounded test duration and clean exit; report explicit errors on failure.
- Compare documented kernel-network event data against controlled loopback TCP and UDP transfers, for IPv4 and IPv6. Check actual source/destination ports and event PID; use separate client and server processes before claiming per-app attribution. Loopback alone does not establish external traffic accuracy.
- Then validate independent LAN/external transfer, short-lived process and PID reuse, non-TCP/UDP omissions, large burst/load, loss reporting and idle/active memory/CPU. No surprise uploads or connection to external test services.
- Keep real process/endpoint information local. Only publish aggregate measurements, synthetic test results, and sanitized evidence.
- Report ETW kernel buffer memory separately from app memory. No extrapolated RAM/CPU promises; use release builds and record duration, build and host test conditions.

## Platform references
- [SystemTraceProvider session](https://learn.microsoft.com/en-us/windows/win32/etw/configuring-and-starting-a-systemtraceprovider-session)
- [TCP/IP events](https://learn.microsoft.com/en-us/windows/win32/etw/tcpip)
- [UDP/IP events](https://learn.microsoft.com/en-us/windows/win32/etw/udpip)
- [EVENT_TRACE_PROPERTIES](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_properties)
- [WFP callout driver considerations](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/callout-driver-programming-considerations)
- [Microsoft PerfView kernel event schema](https://github.com/microsoft/perfview/blob/main/src/TraceEvent/Parsers/kerneltraceeventparser.mof)

## Initial observation
In the first controlled test, all raw ETW byte counts matched application bytes with zero reported losses. Both TCP receive families reported local-to-remote endpoints; UDP receive used packet direction. Normalize TCP receive only, then repeat the exact test. A non-loopback test remains mandatory before generalizing. The initial result was not qualified because endpoint direction was incorrect.

### Corrected controlled loopback run
All 16 process/direction/family/protocol comparisons matched precisely (1,048,576 TCP payload bytes per direction and 65,536 UDP bytes per direction, both IPv4 and IPv6). Zero ETW events lost, real-time buffers lost, flow-cap overflow, unknown versions, or truncated records. This validates the loopback test only; independent LAN traffic, process lifetime attribution, sustained and burst throughput testing, and history retention are still open.

### Non-loopback and active download validation

The release diagnostic passed an independent private IPv4 peer test: 128 MiB synthetic TCP upload plus a 16-byte fixture token, 256 MiB synthetic download, and 2,048 UDP round trips (1,200 bytes outbound / 600 inbound). Both peer and client verified content. Each Windows PID/protocol/endpoint/direction counter matched its application bytes exactly. No event loss, real-time buffer loss, flow-cap overflow, unsupported schema, or truncation was reported.

A 64 MiB HTTPS Cloudflare speed-test download, discarded to NUL, returned HTTP 200 and was counted separately by the curl process PID. The captured received TCP payload was 67,206,557 bytes versus 67,108,864 body bytes (+0.146%; TLS and HTTP payload overhead, not Ethernet or IP framing). This is a plausibility check, not an exact wire-byte comparison. No uploads to the public service. The independently verified LAN fixture uses no stored test payload, accepts only one designated RFC1918 peer, and exits after its short-lived test.

A 120-second normal-workload capture also completed without loss. This is not evidence of multi-hour/days retention, app identity, 10 GbE stress, or non-loopback IPv6. Continue measuring those where practical before daily-driver release.

Reproduce on an authorized separate machine with Python 3:

```text
python3 tools/lan-peer.py --bind <peer-private-IPv4> --client <Windows-private-IPv4>
```

Use the short-lived printed ports and token in an elevated Windows terminal; do not open firewall ports or expose the server to the public Internet:

```powershell
.\target\release\fluorite-collector.exe lan-test <peer-private-IPv4> <tcp-port> <udp-port> <token>
.\target\release\fluorite-collector.exe download-test
.\target\release\fluorite-collector.exe capture 120
```

The public download is optional and capped at 64 MiB. The LAN fixture and isolated client must only run on devices you control. Do not publish tokens, host addresses, process lists or raw traces. The test traffic and fixture are not product features.

## Next correctness gate: process lifetime attribution

Before retaining named application history, match the **network event's payload PID and event timestamp** to a proven process lifetime. The same PID can be recycled, and ETW events may arrive out of order. Use process start/end and startup rundown information with a common clock; do not look up the currently running PID after the fact. Bound pending data and lifetime cache size. Unresolved or ambiguous bytes must appear as Unknown app with coverage counters; event loss is a distinct metric. Derive a durable application identity from corroborated executable information, never a raw PID or kernel pointer. No command lines or SIDs are needed.

Synthetic regression requirements:
- PID 42 belongs to A during [10,20), B during [30,∞); deliver a delayed t19 network event after B appears. Attribute t19 to A, t25 to Unknown, and t31 to B. Sum known and Unknown to the original event bytes.
- Cover already-running process rundown, boundary ambiguity, metadata loss, stale/duplicate starts and ends, and bounded pending data/overflow.
- Then validate a real short-lived sender and an application already running when capture begins; preserve attribution on process exit. Do not write named persistent history until these pass.

Platform references: [Process V2](https://learn.microsoft.com/en-us/windows/win32/etw/process-v2), [ProcessTrace](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-processtrace), [TDH](https://learn.microsoft.com/en-us/windows/win32/etw/retrieving-event-data-using-tdh).

### Process-lifetime implementation

The collector has an optional bounded attribution diagnostic using the legacy SystemTraceProvider process events in the same QPC clock as network events. It requests only ProcessId, UniqueProcessKey and ImageFileName via TDH. A process label is not a durable canonical application key: the diagnostic only accepts losslessly representable ASCII labels until path/Unicode corroboration is built. Start/stop/rundown reconciliation operates on event time. Ambiguous boundaries, missing identities, and exceeded buffers remain Unknown; verified plus Unknown decoded bytes must equal all decoded network bytes. An unreliable lifecycle window (event or metadata loss) is not assigned names.

The synthetic suite passes PID reuse and delayed delivery, startup rundown and duplicate events, ambiguous boundaries, stale endings, missing endings, capacity exhaustion and metadata-loss cases. The exact original loopback test, startup process and four short-lived fixture clients passed the elevated live diagnostic. The ordinary-workload audit then measured lifetime coverage. No named real history is stored at this stage.

```powershell
.\target\release\fluorite-collector.exe self-test
.\target\release\fluorite-collector.exe attribution-test
.\target\release\fluorite-collector.exe attribution-capture 60
```

### Elevated live attribution validation

On a Windows release build, the original 16 transport comparisons and the same 16 attribution-fixture comparisons all matched exact payload and endpoint expectations. The startup process and four short-lived clients had exact expected TX/RX sums, with 100% known-lifetime byte coverage and no metadata errors, ambiguity, flow or audit overflow, or ETW loss. The fixture took 1.752 seconds, with 21.17 MiB peak working set.

An independent 60.650-second ordinary-traffic window passed accounting for 53,339 decoded network events. Known-lifetime byte coverage was 100%, with no metadata errors, unavailable labels, unsupported versions, truncation, buffer or event loss, or audit-cap overflow. The collector used 21.94 MiB peak working set, 17.85 MiB final working set, 4.02 MiB private bytes, and averaged 0.024% of the 16-logical-processor host. ETW allocated 33 x 64 KiB buffers separately.

This is evidence for bounded process-lifetime correlation, not for durable canonical application identity, indefinite streaming, complete per-app history, loss-free arbitrary loads, or whole-product resource use. The next gate is corroborated full Unicode executable identity and bounded continuous collection before named persistence.

### Unprivileged history and writer validation

The separate `fluorite-history` crate uses pinned rusqlite 0.44.0 with bundled SQLite 3.55.0; Rust minimum 1.89 follows the dependency's declared minimum. The local store accepts only corroborated stable application keys or Unknown, never live PID labels. It uses one writer, minute aggregates, transactional upserts, bounded pages, small SQLite cache, bounded primary database pages and a provisional configurable 7-day / 250,000-row / 128 MiB budget. Age and row-cap pruning remove entire minutes; late data cannot resurrect removed intervals. Persisted retention floors and explicit prune counts signal incomplete history. WAL checkpoints control normal growth, not a hard total file limit if a reader prevents checkpointing. Product ACLs and hard WAL pressure limits are still required.

A bounded 4-slot writer thread preserves batches under queue pressure, acknowledges commits, and drains accepted work before shutdown. The epoch/sequence and last immutable batch ID are committed with the rows; an identical most-recent replay is recognized without doubling data. Skipped/stale/reused sequences fail explicitly. Crash recovery requires an independently verified exclusive instance. The library does not install a service or run public IPC. A production service must retain one continuous ETW session, a bounded event-time reorder and aggregation path, explicit infrastructure/attribution loss, and a secured local UI interface. No process or network information from the workstation was saved in these synthetic benchmarks.

Fifteen history/worker regressions pass: restart persistence, aggregation with Unknown, whole-minute pruning, late input and clock rollback, paging, overflow rollback, unrelated database isolation, exact bundled SQLite version, ordered commit/idempotent replay, queue backpressure, FIFO draining and failed-write recovery. The stress fixture inserted 500,000 synthetic rows, retained exactly 250,000, checkpointed, reopened and scanned in 512-row pages; all totals matched. It passed with both the direct and bounded-worker paths. The latter also queried live pages during ingestion.

```powershell
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo run -p fluorite-history --example history_bench --release --locked
cargo run -p fluorite-history --example history_bench --release --locked -- --worker
```

## Four-resolution timeline

The original timeline implementation uses finalized, ordered one-second samples. Sparse per-app byte/event rows use internal numeric identities, with a separate all-traffic total computed from each simultaneous second. Independent per-tier totals and directional one-second peaks are updated transactionally with the sequence watermark; a sample is never double counted when zooming. Missing seconds and partial observations are distinct from fully observed zero traffic. A graph request selects a compatible aligned retained tier, returns at most 4,096 points, and refuses an unavailable fine range instead of inventing data. The UI is not yet built: smoothing must be presentation-only, with exact raw totals, resolution, peaks and coverage available to the user.

| Resolution | Default maximum age | Provisional usage row cap |
|---|---:|---:|
| 1 second | 1 hour | 400,000 |
| 5 seconds | 24 hours | 250,000 |
| 1 minute | 30 days | 600,000 |
| 1 hour | 366 days | 350,000 |

Caps include total and application rows. Rows and coverage expire by whole buckets; coarse buckets may straddle an age cutoff by less than one bucket. The total retention horizon can be changed between one hour and one year without altering resolution. Shortening it removes expired rows and unreferenced app keys, and bounded incremental vacuum can return reusable pages to the filesystem. Raising the horizon cannot restore pruned history. The service/UI still must persist the selected user setting. Persisted tier floors and explicit coverage show actual availability independent of the requested policy. The previous prototype schema is refused by the timeline; no live v1 history needs migration.

The new worker has a four-entry bounded queue, returns immutable rejected batches, materializes bounded graph queries on its sole database connection, and acknowledges durability separately from submission. A 128 MiB main-database page limit and independent row caps are provisional. If a fine cap is hit, the older coarse totals remain usable; the database returns an error on write/identity-cap exhaustion rather than discarding unacknowledged input. WAL checkpoint pressure is detected before further writes once the WAL reaches 8 MiB, with a blocked checkpoint returned as a visible error; this is a pressure threshold, **not** an absolute on-disk WAL cap during a transaction. A scratch-test reader pinned a snapshot, triggered that pressure, then released it; the same pending batch committed exactly once. The normal graph reader uses the worker, not an independent long-lived reader.

### Release synthetic benchmark

A synthetic year-horizon fixture generated one observed second per retained hour/minute/five-second bucket at older ages and one per second in the latest hour. Application cardinality was 24 for older hourly buckets and 10 for the more recent ranges. This deliberately sparse fixture sizes the retained rows; it does not represent continuous observed coverage of an actual year or destination-level history. It inserted 812,736 application samples in 69,984 observed seconds over 452 bounded batches, retaining 914,400 usage rows across four tiers. No capacity or age eviction occurred in the fixture.

- Ingestion: 3.823 seconds; 7 graph queries during ingestion, worst 66.7 ms.
- Database: 28.48 MiB with zero WAL bytes after checkpoint.
- Peak working set: 11.39 MiB during ingestion; 12.25 MiB including reopening and graph verification.
- Reopened 1-hour, 24-hour, 30-day and year queries: 3.8, 13.6, 33.1 and 13.3 ms respectively. On the hourly range, 1-, 5-, 60- and 3,600-second display steps returned exactly the same upload/download/event totals and observed directional peaks.
- All 38 workspace tests and Clippy passed, including exact zoom/coverage conservation, full/disconnected queue recovery, sequence idempotence, overflow rollback, tier expiration, capacity, configurable horizon, physical file reclamation and blocked-reader WAL recovery.

```powershell
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo run -p fluorite-history --example timeline_bench --release --locked
```

These results qualify the standalone app-level storage model, not background ETW capture, whole-service resource targets, secure IPC, destination-level detail, or the graph renderer. Canonical executable identity and continuous second finalization with gap/loss handling are the next gates before named real history.

## Canonical identity and continuous collector qualification

The legacy network and lifecycle provider stays on one explicitly owned ETW system session. The modern Microsoft-Windows-Kernel-Process provider supplies Unicode image-path start evidence and a creation key. The process-start pair must match a unique classic start within a narrow 10 ms QPC corroboration window; rapid PID reuse, stale modern starts and conflicting paths remain Unknown rather than guessing. Startup rundown uses limited-query process handles observed non-signaled on both sides of a measured QPC instant. That observation is bound to the classic lifetime at the observation instant, not to whichever PID happens to exist later. Native device paths are mapped only when a unique supported drive mapping exists; full path casing and Unicode are preserved. Unsupported namespaces or unrepresentable paths stay Unknown. This is path-based identity, not file-content/signature or file-change detection.

Platform references: [Microsoft kernel-process event schema](https://github.com/microsoft/Tx/blob/master/Generated/Microsoft_Windows_Kernel_Process.cs), [QueryFullProcessImageNameW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-queryfullprocessimagenamew), [EnableTraceEx2](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-enabletraceex2), [high-resolution clocks](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps).

The stricter elevated identity fixture used four short-lived clients from two disposable executable copies with the same basename and distinct Unicode directories. All 16 transport comparisons, all four exact client-path totals and the startup server total matched; aggregate full-path byte coverage was 100%, with no reported ETW loss, conflicts, or schema errors. The fixture peak working set was 22.59 MiB.

The continuous diagnostic uses the same trace session throughout capture. The callback uses a bounded 32,768-entry nonblocking ingress queue and never calls the writer or performs process-object path queries. The aggregator reconciles event-time evidence, retains only active or pending lifetimes, buffers up to 131,072 network events and a bounded lifecycle/observation set, and finalizes seconds after an initial three-second reorder allowance. UTC is anchored to QPC and checked for material time changes. Timeline batches of up to five seconds (and at most 2,048 app rows) are written by the existing worker. First/last seconds are marked partial. These are finite validation limits, not proven loss-free guarantees under arbitrary sustained traffic. Late or dropped events, schema errors, clock jumps and capacity errors disqualify the scratch window; durable loss/clock-gap invalidation and service restart policy are required before real history is kept permanently.

Elevated release results on Windows:

| Metric | Controlled fixture | Ordinary traffic |
|---|---:|---:|
| Elapsed | 15.939 s | 90.703 s |
| Decoded and stored events | 4,208 | 3,120 |
| Persisted bytes match decoded bytes | Exact | Exact |
| Verified full-path coverage | 100% | 100% |
| Observed / complete seconds | 17 / 15 | 92 / 90 |
| Lost / late events and metadata errors | 0 | 0 |
| Peak collector + history working set | 25.95 MiB | 25.08 MiB |
| Final working set | 20.32 MiB | 19.64 MiB |
| Average CPU (share of 16-logical-processor host) | 0.086% | 0.022% |
| Graph queries during collection / worst time | 2 / 6.2 ms | 17 / 2.4 ms |

Reopening the committed timeline produced exact all-traffic byte/event totals and the expected independent app and startup-process TX/RX counts. Both temporary executable and database fixtures were removed after the runs. The earlier finite identity-only ordinary test also conserved all decoded bytes, including a small explicitly Unknown portion. A low-traffic 90-second ordinary run does not establish high-throughput streaming, hours-long operation or whole-product resource use.

All 47 workspace tests and Clippy passed. No service, firewall rule, telemetry, real permanent history or public IPC endpoint was installed. Next qualify sustained/burst streaming, persisted health/gap markers, orderly service ownership and restart, authenticated local IPC and UI resource measurements.


## Sustained streaming and durable health recovery

The recovery-aware timeline schema (v3; no installed v1/v2 live history to migrate) stores finalized second eligibility separately from observed bytes. The worker writes observed byte/event totals provisionally; an explicit health confirmation upgrades only eligible seconds within the active epoch. The collector queries its own trace every five seconds and confirms finalized coverage after the reorder allowance, with a final health checkpoint after stopping and draining the trace. Startup and shutdown edges are partial based on actual trace start/stop brackets. The UI must not treat pending or missing coverage as complete zero traffic.

Late evidence, detected ETW or ingress loss, clock gaps and collector errors can create durable bounded gap records. A gap removes unconfirmed eligibility and invalidates previously confirmed coverage; recent fine flags allow exact subtraction across tiers, while older overlapping coarse buckets are conservatively incomplete if the fine flags have expired. Observed bytes are never fabricated or erased by the invalidation. Identical gap retries are idempotent. An actual fixture child exited abruptly without closing its database or marking its writer clean; exclusive recovery reopened committed values, retained the confirmed seconds, left the provisional seconds incomplete, and recorded the unclean restart. A 600-second pending-health cap and 4,096 fault-record cap bound the metadata. The diagnostic still discards its scratch history when its test fails; production must handle failure to persist a fault, reconcile health after a service restart, and define access/lifecycle ownership before keeping permanent real history.

The paced workload used two independent loopback child processes with identical executable names and separate verified Unicode paths. Each exchanged and checked 4,026,531,840 payload bytes in each direction in 60.09 seconds (536.0 Mbit/s each direction), with no network/disk payload outside the localhost test. Both app totals matched exactly. Both sides are counted by the collector (loopback totals are not internet billing or NIC wire bytes). Traffic generation ran in separate children, so the collector CPU measurement excludes their work.

| Metric | 15s controlled regression | 60s paced load | 120s ordinary |
|---|---:|---:|---:|
| Decoded and stored events | 1,612 | 18,305 | 4,404 |
| Captured/stored bytes | Exact | Exact | Exact |
| Verified executable path coverage | 100% | 100% | 100% |
| Observed / confirmed complete seconds | 17 / 15 | 64 / 61 | 121 / 119 |
| Health checkpoints | 4 | 13 | 24 |
| Reported ETW, ingress, late or metadata loss | 0 | 0 | 0 |
| Peak collector + writer working set | 26.23 MiB | 25.99 MiB | 25.39 MiB |
| Final working set | 20.41 MiB | 20.32 MiB | 19.61 MiB |
| Avg CPU (fraction of 16-logical-processor host) | 0.104% | 0.022% | 0.018% |
| Queries during capture / worst latency | 3 / 0.3 ms | 12 / 0.4 ms | 23 / 0.5 ms |

All 55 workspace tests and Clippy passed. This validates the stated bounded workload and recovery-aware storage model, not hours-long endurance, sustained external link saturation, high connection-cardinality or a whole installed product. The durable service, secured local interface, destination-level data and filtering still need qualification. All three scratch databases and test executable copies were removed after their runs.

## Local read-only IPC and recent destination detail

The first transport is an isolated diagnostic, not an installed SCM service. It uses a Windows byte-mode named pipe with a protected explicit DACL (SYSTEM and one exact operator SID; client gets individual data/read-attribute/synchronize rights, not generic write/create-instance), local clients only, a first-instance guard, one instance and one request per connection. The server authenticates the kernel client token after receiving a bounded frame, reverts impersonation before querying history, and aborts if revert fails. The diagnostic client requests identification-level security and verifies the expected server PID. Production must independently pin the installed SCM server and secure binary/ProgramData ownership (the test server and client deliberately share an ordinary account); an unrelated-user, remote-client and elevated-service ACL matrix remains required in a VM. A four-second total connect/read/write/ACK deadline uses overlapped operations, cancels and drains pending I/O before freeing buffers, and never uses a blocking unbounded flush. The sole SQLite worker retains ownership; UI queries use nonblocking admission and a two-second reply deadline. No user-controlled SQL, file access, process execution, policy changes or filtering commands exist in the protocol.

Versioned frames cap requests at 1,050 bytes and responses at 262,168 bytes. The read-only requests are retention/status, graphs with bounded aligned ranges and optional verified app key, and recent destination summaries. Actual response data contains independent transmit/receive bytes and one-second peaks, observed/complete coverage, source resolution and explicit unlisted destination totals; no byte count is inferred from a chart. A separate client process successfully received 160 status bytes, 230,420 graph bytes (3,600 one-second points; including a 500-Mbit/s observed spike, observed zero seconds, and an unobserved second), a 128-byte exact one-peer summary, and a 22,568-byte high-cardinality summary with 511 listed peers and two exactly counted Other events. Native pipe tests reject unknown/malformed/oversized requests, wrong peer SID or server PID, another first-instance creator, and a stalled peer.

Destination attribution preserves the remote endpoint from the already validated directional decoder, using protocol, peer IP and port, rather than the local ephemeral port or an inferred domain. The same event-time executable identity determines app totals and endpoint keys. The in-memory recent detail prototype retains the current aligned minute plus four previous minutes, at most 512 app/peer rows per minute (2,560 rows total). Once full, it retains known keys and explicitly accounts for every unlisted event; the durable app history is not affected. Per-app Other is the exact difference from the independent timeline over the same finalized seconds. A missing/uncommitted window is unavailable, not zero. No DNS or traffic payload is queried. The legacy raw PID/flow map is disabled only for streaming because duplicate details are no longer needed. Six hundred synthetic minutes test expiration and exact overflow conservation. This is recent-only detail; persistent destination-history policy is not yet selected or implemented. Live TCP/UDP v4/v6 endpoint matching, paced throughput/resource regression, installed service ownership, and integration with a continuously published UI snapshot still need verification.

Platform references: [Named pipe security and access rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights), [CreateNamedPipeW](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createnamedpipew), [ImpersonateNamedPipeClient](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient), [CancelIoEx](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex).

61 workspace tests and Clippy passed before the final expanded separate-process synthetic fixture; the release diagnostic also passed. No service, firewall change, permanent capture or external connection was made.

### Live endpoint regression (release, elevated finite diagnostics)

The authorized controlled fixture passed all eight exact remote IP/port/transport comparisons (client and server for TCP/UDP over IPv4/IPv6), including independent totals for two same-basename executables. The paced loopback test exchanged 4,026,531,840 bytes (3.75 GiB) each direction in 60.08 seconds, 536.2 Mbit/s each direction. All three runs conserved every observed byte and event between endpoint summaries, per-app history and decoded totals, with no overflow, unknown app, lost/late event, metadata error or capacity failure.

| Metric | Controlled fixture | Sustained loopback | Ordinary traffic |
|---|---:|---:|---:|
| Elapsed | 15.936 s | 62.827 s | 120.730 s |
| Decoded and stored events | 1,466 | 41,930 | 52,361 |
| App/peer minute rows | 48 | 177 | 223 |
| Distinct remote peers | 43 | 100 | 98 |
| Observed / confirmed complete seconds | 17 / 15 | 64 / 62 | 122 / 119 |
| Health checkpoints | 4 | 13 | 24 |
| Collector + writer final working set | 20.55 MiB | 20.46 MiB | 19.78 MiB |
| Peak working set | 26.84 MiB | 26.68 MiB | 26.04 MiB |
| Private bytes (final) | 4.20 MiB | 4.39 MiB | 4.23 MiB |
| Average CPU (fraction of 16-logical-processor host) | 0.110% | 0.039% | 0.021% |
| Queries during capture / worst latency | 3 / 0.2 ms | 12 / 0.4 ms | 23 / 0.5 ms |

The added recent endpoint model remains lightweight in these limited workloads: the previous ordinary run without it ended at 19.61 MiB and peaked at 25.39 MiB, but the workloads differ, so this is not an isolated attributable memory delta. No retained endpoint overflow occurred in these live workloads; explicit overflow conservation was separately tested using synthetic high-cardinality fixtures. Scratch directories were removed and the collector exited. No installed service, UI/tray measurements or persistent endpoint history are claimed; the authenticated transport and continuous collector were tested separately. Next integrate continuous publication with authenticated queries and qualify the service boundary before a permanent installation.

## Continuous authenticated read interface (pre-installation)

The continuous diagnostic preserves one owned pipe instance for the entire capture. The transport thread keeps a pending overlapped accept until a connection or explicit stop, reuses the same first-instance-protected name after each disconnect, authenticates every request, bounds connected transactions to four seconds, and rate-limits churn. It never takes the capture lock or executes SQL directly. A separate one-slot external read lane and a cloneable read-only handle cannot consume any of the four owner write/control slots. The worker prefers queued owner work, then one external read; a query already executing may finish, so nonzero read latency is still measured rather than claiming absolute priority. No extra SQLite connections or pinned WAL snapshots are introduced. A timed-out reader cannot keep the owner worker alive.

The publisher clones a bounded recent endpoint snapshot only after a completed health confirmation and committed-second drain, currently at approximately five-second checkpoints; this is a confirmed snapshot cadence, not the proposed final one-second live presentation. The window request reports exact retained start/end seconds and is explicitly unavailable before the first publish. The endpoint response is cross-checked against the matching graph interval, including observed/complete seconds, exact byte/event totals and Other. Invalidation or failure ends the finite diagnostic; production still needs an explicit unavailable/stale state and restart ownership policy.

A separate unprivileged client process against an incrementally written synthetic history observed 32 exact matching endpoint/graph pairs across 16 advancing committed windows spanning 19 seconds. The client held a partial request open beyond the deadline; the server recovered the same pipe name, completed 65 requests, rejected one timed-out request, and shut down cleanly. Worst combined query-pair latency was 102.8 ms, including reconnection and the deliberate 50 ms per-transaction pacing. The native regression also committed a writer batch while the client was stalled; an idle shutdown completed in under one second. All 63 workspace tests, Clippy, and the previous four separate-process protocol checks passed. No service was installed or firewall modified. Real capture under concurrent IPC and a separate elevated-service/unprivileged-operator security matrix remain required.

### Concurrent live IPC release regression

Both finite elevated diagnostics used the actual ETW session, history worker, bounded endpoint publisher and separate reconnecting client process. Each deliberately stalled a partial request beyond the deadline; one timeout was rejected in each run, then traffic/history queries continued against the same pipe instance. All endpoint totals and exact app bytes matched, including 4,026,531,840 bytes each direction for the paced two-child loopback workload in 60.10 seconds (536.0 Mbit/s each direction). No lost/late events, identity conflicts, unknown bytes, endpoint overflow, metadata errors or capacity errors were reported.

| Metric | Sustained loopback + IPC | Ordinary traffic + IPC |
|---|---:|---:|
| Elapsed | 62.841 s | 120.763 s |
| Decoded/stored events | 17,311 | 6,475 |
| Matched live peer/graph query pairs | 85 | 212 |
| Advancing committed windows / span | 8 / 40 s | 20 / 100 s |
| Completed pipe requests / timed out | 188 / 1 | 442 / 1 |
| Worst graph + peer query pair | 115.7 ms | 112.6 ms |
| Observed / confirmed complete seconds | 63 / 61 | 122 / 120 |
| Health checkpoints | 13 | 24 |
| Collector, writer and pipe final working set | 20.62 MiB | 20.52 MiB |
| Peak working set | 26.86 MiB | 26.46 MiB |
| Private bytes | 4.38 MiB | 4.70 MiB |
| Average collector CPU (fraction of 16-logical-processor host) | 0.036% | 0.038% |

CPU and memory numbers exclude the independent diagnostic reader and traffic children; the actual UI/tray does not exist yet. The previous ordinary collector-only run ended at 19.78 MiB and peaked at 26.04 MiB, but ordinary traffic differs between runs; these are comparisons, not exact incremental cost. Both test processes and the scratch databases/executable copies exited or were removed. The tests did not install a service, persist personal capture, or modify any firewall settings. The next lifecycle qualification must cover shutdown under traffic and stalled reads, synthetic short/long suspend/resume gaps without fabricated idle or unbounded catch-up, restart ownership and explicit stale/unavailable status. Installed SCM and distinct unprivileged operator security still require isolated VM validation.

## Background lifecycle foundations (pre-installation)

The stream now acquires an exclusive Windows file-share lock in its history directory before opening the timeline. Each capture gets a random GUID epoch; borrowing the owner prevents reopening while the earlier worker still lives. A competing owner is denied, and only the exclusive owner requests unclean recovery. A fresh capture cannot begin on or before the last committed UTC second: a rollback or overlapping restart must wait for a fresh boundary, not rewrite existing history. The current diagnostics create/remove the lock inside their unique scratch directories; production still requires an installer-owned, non-reparse, ACL-protected data directory. Normal retention eviction is not a fatal writer error; finite verification still compares the complete capture interval exactly.

The collector checks the QPC-to-wall mapping and precise unbiased interrupt time (which excludes sleep/hibernate) before either a health checkpoint or terminal/periodic finalization. It rejects a material difference or more than ten seconds between monitoring checks rather than enumerating missed seconds. On a detected discontinuity it marks a clock gap, preserves finalized observed bytes, invalidates affected health eligibility and accounts for the bounded pending events known at the interruption. A new capture must obtain fresh event-time process evidence. It does not manufacture zeros for downtime. The finite diagnostic stops its owned trace on this error; automatic supervised service restart and actual SCM power notifications remain to be implemented and tested. The internal graph probe is limited to the latest 60 seconds so it cannot eventually exceed its fine-resolution history window.

The IPC live state has explicit warming, available and unavailable values, plus the last confirmed exclusive boundary (or -1 if none). Invalidation clears the peer/window snapshot without discarding durable history, rejects a stale same-boundary republish, and rejects an in-flight query if its publication generation changed before the reply was prepared. A client must still treat disconnect, an aging confirmation watermark, or an unavailable reply as unavailable. The real pipe test demonstrated warming, publication, invalidation and a new committed boundary before republishing.

Synthetic two-minute and eight-hour suspend/resume tests exercised the actual Windows exclusive lock, capture model, worker transactions and reopen path. They detected discontinuity, retained exactly five observed seconds and 165 sent bytes across separate fresh epochs (including an acknowledged but not health-confirmed observation), preserved two confirmed seconds, and represented all downtime as unobserved. The first resumed second was partial, no per-second catch-up records were inserted, and an overlapping restart was refused. The long gap uses compatible coarse history rather than resurrecting expired fine-resolution points. These are injected time samples, not a real physical suspend test. All 65 workspace tests, Clippy, and the four existing separate-process IPC checks passed.

References: [QPC and sleep](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps), [QueryUnbiasedInterruptTimePrecise](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-queryunbiasedinterrupttimeprecise), [SCM state transitions](https://learn.microsoft.com/en-us/windows/win32/services/service-status-transitions). The next finite elevated test stops during an independent loopback load and a partially transmitted read request, then reopens the same disposable history for another independently owned capture. No service or firewall rule is installed.

### Actual stop/restart while traffic and a stalled reader were active

The release lifecycle diagnostic ran two distinct randomly identified capture epochs against one disposable locked timeline. Each started an independent 15-second, 503,316,480-byte (480 MiB) loopback transfer in each direction (268.0 and 267.8 Mbit/s), deliberately held a partial pipe request open, and signaled capture shutdown at eight seconds while the traffic was still running. The stalled request timed out, the owned ETW trace drained and stopped, the pipe exited, and the history worker closed cleanly in 2.065 s and 2.063 s from the stop signal respectively. The traffic children completed afterward; their unmonitored tail was not treated as captured data.

Across the two epochs 1,655 and 1,691 events and every observed TX/RX byte matched the stored timeline, with 100% verified executable attribution, exact recent endpoint conservation, and no ETW/ingress losses or metadata errors. Reopening the same timeline returned exactly the aggregate observed bytes once, with 19 observed and 15 confirmed-complete seconds, separated by eight genuinely unobserved downtime seconds. No fabricated idle buckets were produced. The full diagnostic took 32.619 s; collector/worker/pipe working set ended at 20.14 MiB (26.65 MiB peak), 4.34 MiB private bytes, and 0.060% host CPU. The temporary DB, ownership lock, trace and processes were cleaned up. This qualifies finite stop/restart, not installed service startup, automatic wake/relaunch or an unrelated-user access matrix. No permanent service or firewall modifications occurred.

## SCM service candidate (not installed)

The native SCM entry point, protected code/data preflight, restricted LocalService identity, supervised power/stop/restart controls, exact operator pipe ACL and SCM-pinned client are implemented. Service mode refuses interactive direct execution; the uninstalled read test returns service-not-found. All 72 workspace tests, Clippy and the four existing interprocess fixture queries passed. Tests additionally reject broad/noncanonical operator SIDs, code mutation/ownership rights, malformed or mismatched trace lease identities, and prove bounded retry and fresh synthetic power epochs. Existing lifecycle/ETW diagnostics remain unchanged in their external behavior.

A protected trace journal records our GUID before the service starts an ETW session; a later startup may recover only a matching returned GUID and handle, with exact logger mode and network/process flags, never by a sweep or name prefix. The finite elevated trace-lease diagnostic is prepared but has not yet been run. The actual restricted LocalService ETW privileges, protected runtime ACLs, SCM transitions, unrelated-user rejection, crash/wake behavior, and installed process resource usage remain unqualified. See [the disposable VM acceptance plan](service-vm.md). No service has been registered, and no group, account, privilege or firewall changes have been made on the daily driver.

The first elevated owned-trace recovery check did not qualify: the strict query-property comparator rejected the session. The original Session guard stopped the exact owned trace on error and removed its scratch journal; the test did not stop a different trace or install a service. The next diagnostic compares the actual returned GUID, handle, mode, flags, and logfile offset for handle-based and name-based queries without changing the recovery conditions. Do not relax ownership checks until the discrepancy is identified.

The targeted elevated comparison isolated the exact discrepancy: both direct-handle and zero-input-GUID name queries returned the original GUID and original handle, matching TCP/IP/process flags (0x10001) and no logfile. Windows added 0x00400000 to log mode, changing 0x02000100 to 0x02400100. This is the documented EVENT_TRACE_STOP_ON_HYBRID_SHUTDOWN default, selected by ETW according to Session 0 context when neither hybrid-shutdown option is specified. The candidate now explicitly requests that shutdown mode only for journaled service sessions and requires the exact three-bit mode during recovery; persistence on hybrid shutdown and every other mismatch remain rejected. The targeted regression and Clippy pass. A new live test is prepared; do not claim live recovery success until it passes. [Microsoft logging mode constants](https://learn.microsoft.com/en-us/windows/win32/etw/logging-mode-constants).

The corrected elevated owned-trace check passed. Both handle-based and zero-input-GUID name queries returned the exact original GUID and handle, 0x02400100 log mode, 0x10001 network/process flags, and no logfile. Recovery stopped only the queried owned handle, confirmed the session was absent, and cleared its journal; no scratch directories or collector processes remained. This qualifies recovery for the tested owned trace under elevation, not the lesser-privileged SCM token.

### First isolated SCM startup

A disposable Windows 11 guest accepted the exact release executable, the demand-start LocalService registration, restricted service SID, the explicit SeChangeNotifyPrivilege profile, and the protected code and data ACLs. The first start returned SCM 1053 before the service connected. The guest lacked VCRUNTIME140.dll, an imported runtime dependency. A direct original-versus-static executable comparison returned 0xC0000135 for the original and reached the application's expected not-running error for the statically linked build. The self-contained executable then connected to SCM, entered START_PENDING, passed the identity and protected-path preflights, and stopped with service-specific error 20 (initial capture failure), not 1053. No privileges were broadened.

MSVC builds now link the CRT statically. The capture supervisor no longer hides an original ETW error when the aggregator reports a missing terminal marker; both errors are retained. All 73 workspace tests and Clippy pass, including the new error-preservation regression. The actual capture-start operation and necessary privileges remain to be verified. No daily-driver service, account, privilege or firewall changes have been made.

### Restricted service ETW permission experiment

The self-contained service reaches its startup checks in a clean Windows 11 VM. Without additional session permissions, both the original system logger and an isolated normal real-time manifest-provider probe return Windows error 5 at `StartTraceW`. This identifies the permission boundary before an event provider is enabled, not a traffic-decoding failure.

A separate, bounded test under the same restricted LocalService token and existing service SID used a unique fixed test-session GUID. An administrator granted only that service SID query, create/update real-time, and real-time consumption access for that GUID using `EventAccessControl`. No profile privilege, group membership, provider ACL, or general service privileges changed. The probe then successfully created its normal real-time ETW session, enabled `Microsoft-Windows-Kernel-Network` (IPv4 and IPv6 keywords) and `Microsoft-Windows-Kernel-Process` (process keyword), opened its consumer, received 28 network and 3 process events during a small loopback workload, and stopped its own session with zero reported ETW event loss. The original executable hash and ACL were restored and the temporary session permission removed; the pre-test ETW security descriptor was verified restored. This proves scoped access feasibility, not byte-level or identity parity. No production backend was changed.

Next validation: exercise all eight manifest traffic event IDs, verify payload layouts against published event metadata and exact directional TCP/UDP IPv4/IPv6 byte counts, and test process enumeration, starts, exits, PID reuse and distinct account paths. Only then consider an installed manifest backend. Its owned fixed session GUID, service-specific access installation/removal, stale recovery, and least-privilege client authorization must be independently qualified. The existing classic backend remains the tested development baseline.

Reference: [Microsoft EventAccessControl](https://learn.microsoft.com/en-us/windows/win32/api/evntcons/nf-evntcons-eventaccesscontrol).

The follow-up manifest probe transferred exactly 32,768 bytes over TCP and 16,384 bytes over UDP, independently on IPv4 and IPv6 loopback. All eight v0 send/receive event IDs produced the exact expected bytes for the workload PID (one TCP record per direction and 16 UDP records per direction), with zero decode errors and zero reported lost events. Process capture-state succeeded and produced 156 enumeration, one start and two exit records in the bounded run. The probe did not yet qualify full path/lifetime attribution or endpoint orientation. Its scoped session grant and binary were removed/restored and verified again. These results justify a separate candidate backend, not replacing the classic development baseline yet.

### Rust manifest candidate, finite live diagnostics

An isolated candidate branch reuses the bounded collector, timeline and endpoint history without substituting the previous classic backend. The full controlled four-case startup-server/two-same-basename-child fixture passed: independent app histories matched 2,097,152 and 131,072 bytes in each direction, all eight controlled client/server endpoint checks passed, and the startup process matched 2,228,224 bytes in each direction. Across all traffic captured during the fixture, 2,038 events conserved exactly, 99.9021% of bytes had canonical paths, zero decoding or metadata errors/loss were reported. Final/peak working set was 11.29/16.23 MiB.

A separate 60-second ordinary workload conserved every one of 3,936 decoded events through durable history and endpoint totals, with 99.7318% byte coverage by verified paths; 7,080 bytes remained Unknown. Zero late records, conflicts, capacity errors, ETW loss or durable faults. Final/peak working set 10.20/15.27 MiB; CPU averaged 0.014% of the 16-logical-processor host. No installed service or firewall was changed. These results are not a matched classic-vs-manifest throughput benchmark. The candidate accepts process enumeration only during the startup reconciliation window, never retroactively assigns a process before its observed lifetime, and does not pretend the same manifest event is independent corroboration.

An explicit candidate SCM entry point now accepts one installer-generated UUID v4 in addition to the exact operator SID. The service remains restricted; per-installation ETW rights are granted separately by the future installer. The FTR2 journal holds that configured GUID and a distinct randomly generated epoch identity, which determines the logger name. Recovery only queries that exact journaled name with zero input GUID and requires the expected returned session GUID, nonzero handle, real-time-only mode and no file or classic flags before stopping by returned handle. No rejected StartTraceW request confers ownership. Classic FTR1 recovery remains separately validated. Live exact-query/recovery, sustained IPC and restart tests remain gates before the next disposable VM installation.

### Candidate ownership and high-load qualification

Both elevated, finite ownership diagnostics recovered only the exact service-style scratch session and verified its journal/session were absent afterward. The manifest query returned the exact configured GUID and owned handle with mode `0x00400100`, flags `0`, no logfile; the classic control returned `0x02400100`, flags `0x10001`, no logfile. No installed service was involved. Both passed.

The 30-second concurrent load test transferred 2,013,265,920 bytes in each direction at 535.1 Mbit/s each way. Both same-basename paths matched exactly, every one of 17,343 decoded events was conserved into durable history, 22 live graph/peer query pairs matched, and one stalled request timed out and recovered. No ETW/ingress loss or late records; 99.9999% canonical path coverage. Worst query pair 83.7 ms, CPU 0.012% of the 16-logical-processor host; final/peak working set 11.59/17.29 MiB.

The stop/restart fixture ran two independent 480-MiB-per-direction traffic workloads (267.9 and 267.7 Mbit/s), each with a stalled reader. Stop completed in 2.077 and 2.069 seconds respectively, all observed bytes and events were conserved, and reopening the database preserved exact totals across distinct epochs and eight unobserved downtime seconds. No ETW/ingress loss or durable faults. Final/peak working set 11.28/16.56 MiB. All four finite diagnostic commands exited successfully, with 79 unit tests and Clippy passing. The installed restricted token, ordinary operator access, crash recovery under SCM, and unrelated-account denial matrix still need a clean disposable guest qualification. Main and the host service/firewall configuration were unchanged.

### Installed manifest/firewall campaign (in progress)

Persistent guest-only key authentication survived a graceful reboot. Both services start with the explicit SeChangeNotifyPrivilege profile; the collector remains LocalService and restricted, with narrowly granted per-installation ETW rights. The operator requires exact SCM query-status access and exact process query-limited-information/synchronize rights, without process memory, terminate, duplicate-handle, write-DACL or service stop/change-config access. The runtime grants only those pin rights on its own process. After installing the bounded pipe-busy reconnect fix, authenticated graph/peer queries matched, and the unrelated standard account was denied both services. Both standard accounts were denied protected code mutation, direct history read/write and service mutation rights. The operator alone could pin both processes. No host service, account, privilege or firewall configuration changed.

Eight independently launched, content-validated TCP/UDP IPv4/IPv6 loopback transfers from two ordinary accounts, using identical executable basenames in different directories, each yielded exactly 2,228,224 TX and RX bytes and 260 events in its own application graph/peer history. No cross-attribution.

The restricted broker could read rule state, but native rule creation returned E_ACCESSDENIED. With explicit approval, only the separate LocalSystem firewall broker switched to an unrestricted service SID with the same required privilege list and exact runtime SID/principal checks. Both services started; the collector stayed restricted. An actual standard operator created exactly an inbound/outbound block pair, repeated block idempotently, and verified persistence after broker restart. Both rules independently matched the exact fixture program and direction; repeated unblock removed them. A controlled guest inbound connection passed before block, timed out while blocked, and passed again after unblock; the separate same-basename fixture remained reachable while the first was blocked. A foreign same-name sentinel was refused by status/block/unblock and remained unchanged, protected system path refused, and all explicitly created test rules were removed. The guest-to-host outbound fixture timed out even before block; no host firewall change was made, so independent outbound enforcement is still unqualified.

Deliberate termination of the hash-verified installed collector left its exact prior trace journal. Restart created a new process and journal epoch, retained the timeline file, and left the broker running. Durable gap semantics prior to this test were verified in the finite crash/reopen tests. Both binaries build with all 82 workspace tests and Clippy passing. The VM remains active; final restore and remaining negative/lifecycle tests are pending.

Both installed pipes recovered after incomplete requests reached their deadlines, and unrelated standard-account direct pipe opens were denied. Removing only the exact installation ETW permission prevented service startup with code 20; restoring that grant restarted capture. Invalid data ACL and invalid executable ACL individually caused startup refusals with codes 13 and 12, respectively. The original ACLs were restored and binary hash verified before restart. The VM is retained for the newly approved native firewall management scope.

Policy inventory investigation: the disposable guest had 484 local and 484 effective rules; there were 113 groups with duplicate display labels but no duplicate local InstanceIDs. Direct WMI provider queries using explicit policy store context agreed with the NetSecurity counts. Therefore display names and application paths are unsuitable identifiers for editing arbitrary rules. The provider is the planned source of stable rule IDs and origin, and installed broker access still needs qualification.

The native Rust policy probe matched the independently measured 484 local/effective rules (113 repeated display-name groups, zero repeated local IDs) both as a standalone VM diagnostic and through the existing minimal-privilege broker. The authenticated ordinary operator completed both inventories in ~1.6 s; an unrelated account was denied. No additional privileges were needed. The current two services measured 15.29/12.79 MiB working sets (5.69/2.25 MiB private) after native policy access, not including the eventual UI.

A native exact-local-rule diagnostic now uses the provider's stable InstanceID rather than its display label, accepts only eligible local persistent application rules, fingerprints the provider rule and associated scope, and requires a fresh review token before changing only Enabled. Windows returned a successful method call without a result object; independent readback and the complete scope comparison, never the missing output object, establish success. A synthetic rule not created by fluorite was disabled and re-enabled through the ordinary operator broker, while a second rule with identical display label remained untouched. The old version token was rejected after both an enabled-state change and an independent port-scope change; nonexistent and wildcard identities were rejected, and the unrelated operator was denied. The stricter protected-owner/action/direction eligibility checks retained the round-trip behavior. All 83 unit tests and Clippy pass. This is a narrow provider qualification, not a production full policy viewer/editor; WMI latency/error handling, per-direction UI, nonlocal effective policy, Ask to Connect and outbound enforcement remain open gates. No host rules were changed.

### Optional Ask to Connect: scoped WFP feasibility (not enabled)

The separate lab-only Rust example creates one persistent WFP ALE_AUTH_CONNECT_V4 block filter and private sublayer in a transaction, constrained to the exact synthetic executable, TCP, IPv4 loopback and a single high test port. It makes no system-default policy change. Windows normalized the requested sublayer weight from 0x2000 to 0x2001 and added the documented INDEXED filter flag (persistent/indexed flags 65); the comparator checks both identities, exact label, action, layer, four exact scope conditions and these narrowly observed metadata values. The test refused to alter the objects until this was identified. The filter blocked the target before TCP establishment (Winsock 10013), while the other same-basename app still completed the fixture. The filter persisted after the writer exited and across two actual guest boot timestamps. The second enforcement run occurred after reboot, with both demand-start product services stopped; the same target was denied and the unrelated app succeeded. Existing WFP net-event collection was already enabled; no global settings were changed. A bounded enumeration found one exact own-filter/app/port classify-drop event. Thus the basic enforcement and notification evidence are possible without a custom kernel driver. The isolated filter and sublayer were removed atomically and confirmed absent, after which the target reconnected. All synthetic firewall rule fixtures were removed; the sole remaining lab-named rule is the approved guest SSH access rule. Both existing services were restarted successfully.

This proves a persistent scope-limited test filter and observed deny event, not a complete default-deny policy. Still required before optional mode: authenticated broker WFP access/ownership, explicit known-app allow decisions in a dedicated sublayer, soft-permit arbitration against other blocks, IPv6 and UDP, service/system connectivity, policy updates and reliable bounded event subscription/notification, safe user-approved off/recovery/uninstall, and no weakening of existing Windows filtering. Do not enable a broad default-deny policy during the isolated test. The exact independent outbound Windows Firewall COM enforcement test remains incomplete because the host-side baseline listener was not reachable; scoped WFP outbound enforcement was independently verified instead.

A second, separately scoped dynamic WFP arbitration fixture tested one IPv4 loopback TCP port only: an unknown same-basename app received Winsock 10013 while the known app passed via a higher-weight soft permit in the same sublayer. Adding an independent lower-priority sublayer block for the known app denied both, proving the approval did not override that independent block. Both dynamic sessions closed and all fixture objects were independently confirmed absent. This is a controlled arbitration test, not a guarantee about every possible third-party hard-permit/deny policy combination. No default firewall actions changed.

A separate opt-in lab build (`lab-wfp`, excluded from the default build) exposes only the hardcoded, guest-name-guarded test fixture operations through the exact authenticated broker. The current unrestricted service SID / required SeChangeNotifyPrivilege token successfully installed, queried, read deny-event scope and removed the exact persistent WFP filter. An unrelated standard account was denied. Deliberately terminating the hash-verified broker did not interrupt the collector or the persistent block; the known target was denied before TCP connection and the other fixture still passed. After broker restart, authenticated event query and removal succeeded. Independent administrator readback confirmed the persistent and dynamic fixture objects absent. No broader privileges, host rules, or checkpoint changes were needed. Default product builds must not expose the lab WFP operations.

The four-protocol scoped WFP default-deny/known-app arbitration test subsequently passed TCP/UDP for both IPv4 and IPv6. For TCP the unknown app returned Winsock 10013; for UDP it could return a receive timeout instead, so the verifier required zero datagrams delivered to a bound listener, while the known app completed the full controlled echo transfer on the same endpoint. The unknown app delivered no bytes in all four cases and the known app matched; all eight temporary filters and sublayer were confirmed absent after the bounded session. No global policy changes. The default product binary was reinstalled after the lab-feature qualification and accepted native inventory/collector reads while rejecting the lab-only opcode through the real authenticated pipe.

The earlier independent outbound Windows Firewall test is now closed: a temporary LAN-only echo listener on the user's second machine accepted only the test host and exact synthetic payload. The authorized ordinary client inside the VM matched the baseline outbound connection, its native Windows Firewall block pair caused Winsock 10013, a separate same-basename application continued to connect, and removal restored the original application's outgoing connection. All three successful echoes matched exactly. No host/Mac firewall settings were changed, no external traffic was needed, and the temporary listener closed after its third matching transfer. This completes independent real inbound and outbound application rule enforcement and noninterference for the tested TCP cases; it does not make a claim about every protocol on every network.

The shared IPC extraction retains the exact pinned SCM/process identity, named-pipe framing, deadlines and bounded acknowledgements for both services. A new durable app rollup uses the same single retained tier as the graph, top 100 named apps plus explicit Unknown, and exact Other remainder; query grouping is time-bounded through SQLite's progress hook. A regression across 105 named apps and Unknown conserves all TX/RX/events; malformed UI reply shape and conservation regressions pass. The separately built normal-user client matched the live graph exactly in the guest (7 app rows, 65,212 TX / 3,957,845 RX bytes, 563 events, 300 observed seconds), and an unrelated account was denied the same query. Native firewall inventory and normal collector query pairs also passed after extraction. This is real GUI data plumbing, not a synthetic display claim.

The native egui/Glow UI now builds (about 7.10 MiB executable, accessibility enabled, no embedded webview or inspection listener). A labeled demo window was launched on the physical workstation without installing a collector or changing firewall rules; accessibility showed the expected navigation, graph, application rows and time controls. Its initial open working set was 138.71 MiB, explicitly a visible GUI measurement and not part of background steady state. The exact preview process closed fully and was absent afterward; the refined preview rebuilt successfully. Rule-list UI and production tray/installer are not finished. The user can continue using the physical workstation while headless work proceeds.

The real native firewall rule browser now enumerates bounded and paged Windows PersistentStore and ActiveStore snapshots, with stable InstanceID, rule origin, action/direction/profile/admin state and application association. In the guest, both 484-row snapshots matched the independent inventory; 421 application scopes, 9 eligible local edits, zero effective-store edits. Adding two same-label synthetic local application rules yielded exactly 486 rows, 423 application scopes and 11 eligible local edits. The actual typed GUI bindings successfully listed, reviewed, disabled, rejected a stale token, re-enabled and verified the duplicate-label sibling remained unchanged. Both fixtures were independently verified restored and removed. The Firewall page exposes searchable local/effective rules and this reviewed exact enable/disable workflow, with administrative state separate from effective status. Full supersedence inference remains an explicit open requirement; the UI currently labels unresolved effective status as Unknown/conditional rather than fabricate a conclusion.

### Rule scope inference (Windows11-Lab, December 31)
- The non-administrator operator queried the actual native firewall broker through its typed authenticated client. No host firewall changes were made.
- Six temporary rules were installed only for the existing synthetic traffic executable. In Private/inbound TCP, remote address 192.168.8.155: allow port 53219 plus block port 53219 returned Superseded; allow 53219-53220 with that same block returned Partially overridden; a separate allow port 53221 and the block itself returned Active; a disabled allow returned Disabled. LocalSubnet (provider NoRemoteAddress) and a mismatched effective-store origin returned Unknown / conditional. Both conflict replies identified the actual block rule ID, origin, and both compared scopes.
- The unrelated standard user was denied the new endpoint. All six fixtures were removed; both lab services remained running.
- This is bounded, conservative policy inference, not a live connection verdict or a complete Windows Filtering Platform evaluator. Unrecognized predicates, symbolic addresses/ports, insufficient enforcement evidence, rule origin changes, and incomplete scans remain Unknown. The supported comparison covers exact application paths, direction, profiles, TCP/UDP/Any, literal IP/ranges/CIDR and numeric port ranges. Multiple partial denies are not merged into a claim of total coverage. Central policy stays read-only. A real domain GPO deployment and visual UI review remain unverified.


### Standalone notification-area process (Windows11-Lab, December 31)
- Native Rust tray, 334.5 KiB release executable, no eframe/webview, no database, no collector privileges or polling once its icon is registered. The main window opens only on request, in a separate process. Closing/exiting the tray does not stop monitoring or alter firewall policy.
- A hidden temporary task ran the real tray in the existing lab console session. Windows Shell_NotifyIconGetRect returned HRESULT 0 and a nonempty icon rectangle; a second tray instance exited 0; WM_CLOSE cleanly exited the original tray, and no main UI process was present. Measured 9,793,536 bytes (9.34 MiB) working set and 1,527,808 bytes (1.46 MiB) private bytes after 15 seconds; zero additional CPU milliseconds reported during the interval. This is a short idle sample, not sustained production qualification.
- The task and tray fixture were removed, no tray or UI remained, and both services continued running. Their later working sets were 16,642,048 and 13,762,560 bytes respectively; the non-simultaneous sum with the tray sample is approximately 38.3 MiB, below the target. Actual click/open/reopen, Explorer restart, DPI, long-duration workload, installer and physical-host validation remain.


### Durable history retention setting (Windows11-Lab, December 31)
- Schema v4 adds only a validated singleton retention preference. A verified v3 timeline migrates atomically with the configured initial horizon, and explicit changes store the policy in the same transaction as pruning. Reopening with defaults cannot silently undo the chosen retention. The existing nondecreasing retention floor prevents resurrection.
- Two exact installed-collector operations read and compare-and-set the retention horizon (1 hour to 366 days) using the authenticated configured operator and a separate one-request settings queue; owner writes/shutdown take priority. The service derives the pruning time from its own committed observation boundary. Queued expired commands are discarded; a timeout after a mutation starts is ambiguous and the UI rereads rather than claiming failure or success.
- Actual existing v3 lab history migrated during service startup. The operator read 31,622,400 seconds, changed to 604,800 (7 days), stale expected-year mutation was refused, and the unrelated standard user was denied both read and mutation. A real service restart returned 604,800; the lab default was restored to 31,622,400 and live capture returned state Available. All tests used the disposable VM or scratch databases, not ANVIL history.
- The settings page uses fixed resolution tiers and selectable total horizons, explicit confirmation before reducing history, and actual readback. Visual interaction and sustained capture during a large prune remain to be qualified.


### Application action entry point
- Traffic app selection uses the exact executable identity (not a duplicate basename). The selected-app card shows separately what fluorite owns, not a claim that other rules allow the app. A reviewed block adds the already-qualified inbound/outbound pair; removing it removes only that pair. Existing local rules, including rules from another firewall front end, remain independently reviewable in the native Firewall page, accessible via the selected application's path filter.
- In Windows11-Lab the new typed UI client blocked, read status, and removed the owned pair for the disposable fw-B executable, returning to its original unmanaged state. The diagnostic refused any other machine or path; its two staged copies were removed. Visual button interaction remains to be qualified.


### Native setup engine integration (Windows11-Lab, December 31)
- Final user-facing installation must be a conventional Windows setup wizard and Apps & Features uninstall entry; no user PowerShell execution-policy changes or manual PowerShell install. The developer-only packaging utility emits a native setup engine and three executable payloads with manifest hashes. The native engine uses SCM, protected file ACLs, exact per-install ETW session grant and Windows Firewall APIs. Never launches the frontend elevated.
- Fresh package deliberately refused the existing lab installation; the previous disposable services/trace grant were retired and the prior code/history moved to protected lab staging (no snapshot created or applied). The native engine then validated fresh paths, installed restricted LocalService collector and separately restricted-privilege LocalSystem firewall broker, and started both automatically. The regular configured operator read matched peer/graph totals, retention and 484 local/effective rules; unrelated standard account was denied. Actual VM reboot confirmed both automatic services running; collector and broker measured ~26.2 MiB total working set after reboot.
- Native uninstall preflight rejected an altered owned block. Exact scope restored and one disabled rule accepted. Uninstall removed both exact owned blocks, stopped/deleted the two services, removed the unique ETW grant and explicitly authorized new scratch history/paths; a separate foreign synthetic rule remained unchanged and was then removed as test cleanup. Previous campaign evidence remained. Fresh reinstall for the existing console operator passed. No host installation or firewall change.
- The installed tray ran as the non-elevated console user and read live service data. Integrated launch did not produce a window. Direct launch stderr confirmed eframe Glow requires OpenGL 2.0+, not available in this Hyper-V guest. Evaluate Windows Direct3D renderer compatibility before declaring visual integration complete; no actual UI lifecycle pass yet.
- Fresh failure rollback tracks only paths created by that invocation; failure injection remains to be tested. The eventual polished wizard, retained-history reinstall, verified close-window workflow, code signing/distribution and optional Ask to Connect production qualification remain open.


### Direct3D 12 UI qualification (Windows11-Lab, December 31)
- Legacy OpenGL startup failed with egui_glow requiring OpenGL 2.0+. The Direct3D-only build uses eframe's native wgpu path, the OS shader compiler, a low-power hardware preference, and permits the CPU adapter if it is the available compatible device. No extra compiler DLLs or global driver/policy changes. The GUI is still a separate process; neither service nor tray links wgpu.
- The real installed DX12 UI opened successfully by itself in the existing VM console and opened twice through the actual tray. Measured foreground working sets 63,500,288 and 60,772,352 bytes (~60.6 and 58.0 MiB); private bytes 290,304,000 and 291,377,152 (~277–278 MiB) on the software-rendering VM, not directly comparable to the earlier physical hardware benchmark. Tray 9,322,496 bytes working set and 1,503,232 private. Both windows exited, the tray exited, and authenticated live queries returned Available with exact matching peer/graph totals after each close. Services kept running.
- The candidate UI release grows from about 7.4 MiB to 12.1 MiB; compare native hardware working set, private bytes, CPU, launch latency and responsiveness on ANVIL before declaring it the final rendering method. The background memory budget excludes the foreground process and is unchanged.
- A native startup failure dialog now reports the error rather than silently exiting; visual quality, DPI/accessibility, actual end-user packaged wizard, retained history reinstall and prolonged workloads remain separate gates.


### Hardware renderer comparison and final memory-first fallback
- Same demo and window size, physical ANVIL, 7 samples over about 33 seconds per renderer: OpenGL working set ~83.5 MiB, private ~116 MiB, private working set ~48.5 MiB, dedicated/shared GPU memory ~62.3/14.7 MiB. Direct3D 12 working set ~308 MiB, private ~496 MiB, private working set ~182 MiB, dedicated/shared GPU memory ~274.7/226.5 MiB. CPU increments ~0.156 and ~0.078 s respectively. Both demo windows closed. No physical installation or firewall change. The hardware driver and allocation behavior differ from the VM's WARP.
- The pinned wgpu-hal allocation implementation defaults to Performance: initial device/host blocks 128/64 MiB, up to 256/128 MiB. MemoryUsage starts at 8/4 MiB, caps suballocated block growth at 64/32 MiB. We retained all egui device requirements and requested MemoryUsage only for compatibility Direct3D. This is a documented hint, not a global memory limit.
- The hybrid native UI now makes and destroys a tiny hidden WGL probe in its own foreground process; hardware ANVIL probe selected OpenGL, VM probe selected Direct3D 12. A compatibility choice is also available from the tray. Real VM window opened and closed twice from the installed hybrid tray, working sets ~59.1/58.0 MiB, private bytes ~98.3/96.4 MiB (down from ~277 MiB); live peer/graph totals matched after both closes. Host hybrid GUI overhead has not yet been separately remeasured; the tray never initializes either graphics backend.
- 304.9-second VM background workload with UI closed: 30 successful groups of 4 controlled transfers, no failed groups, before/after exact live peer/graph consistency. Real SCM collector PID 9668 remained unchanged. Peaks across the sampled interval: collector WS 16,560,128/private 6,819,840 bytes, broker 11,681,792/1,765,376, tray 9,150,464/1,564,672; sum of individual WS peaks is 35.7 MiB (upper bound, not same-instant total). CPU increments 0.359375/0.046875/0 seconds across a partial sampled interval; a sampler briefly mistook a same-name synthetic traffic process for the service, then was corrected to use SCM PID. No restart occurred. Not a multi-day qualification.


### Native installer rollback and final package
- Forced a genuine service-start failure in Windows11-Lab with a manifest-matched plain-text synthetic collector fixture (not executable code). SCM rejected it (216); the setup engine stopped and removed only the new service registrations, its exact temporary ETW grant, and newly created files/paths. Verified no fluorite service/path remained and the ETW registry value-name set matched before/after.
- Immediately validated and installed the genuine hybrid package from scratch; both services were Running/Automatic, and the native uninstall preflight verified the exact binaries/ownership with zero managed rules. No new VM checkpoint or host firewall/service change.


### Physical development trial and live-chart cadence (December 31)
- The qualified hybrid development package installed on the physical workstation with operator-approved elevation. Both services and the tray started, the normal OpenGL window opened, and authenticated graph/peer and firewall-policy reads succeeded. GlassWire and Windows Defender Firewall services remained running and no existing rule was changed. Initial measured working sets: collector 18.55 MiB, broker 17.61 MiB, tray 10.39 MiB (46.55 MiB combined); foreground OpenGL window 85.77 MiB.
- User feedback identified visible five-second update jumps. A read-only 25-second diagnostic confirmed five advances, maximum five seconds of data per advance, longest interval 5.12 seconds, zero unavailable reads. The ETW health checkpoint interval was five seconds; the frontend query interval did not determine publication cadence.
- Candidate health checkpoint interval is one second with the original three-second ETW lateness allowance, durable confirmation, loss detection and exact coverage unchanged. In the isolated Windows11-Lab with freshly installed candidate: 25 advances in 25 seconds, maximum one second per advance, longest interval 1.06 seconds, zero unavailable reads. Four controlled loopback IPv4/IPv6 TCP/UDP transfers passed payload checks; authenticated graph/peer totals matched before and after. Collector peak working set 15.64 MiB and CPU increment 0.078 seconds during the approximately 35-second test; this is not a long-duration or disk-write qualification. The old disposable lab history was retained in lab staging; no checkpoint was created or restored.
- Revised UI previews are explicitly labeled demo data. Foreground-only gradient areas, chart scrolling, optional bounded display smoothing, time grid, exact measured hover values, latest-bin throughput and total/coverage cards, compact top navigation and per-app traffic share bars. Raw history/bytes remain unchanged and incomplete coverage is never connected. Smoothing tests cover gaps, unchanged measurements and monotone interpolation. All 100 workspace tests and clippy passed; subsequent UI refinements passed UI tests, clippy and release build. The original physical install and history remain untouched by this candidate. A safe upgrade path preserving history and further visual review remain open.

### App-first firewall interface and directional controls
- The live physical-workstation preview reads the existing collector and broker without replacing installed binaries. Actual recently active application names, executable versions and available PE icons were displayed alongside measured per-app sparklines and exact path-specific inbound/outbound effective-store rule counts. The detailed Windows rules view is behind an Advanced button. Blocking and allowing start from the selected exact executable, with explicit review. Counts describe scope-specific rules and never claim a universal allow or deny.
- Metadata uses bounded local executable resource inspection in the ordinary-user foreground worker only, rejecting network/device paths and reparse components. A bounded foreground-only cache and page of 12 graph queries limits UI resource use. Missing metadata falls back to the basename and a monogram. No executable is launched to obtain its name/icon. The preview was opened on live data; no physical firewall mutations were performed.
- New authenticated directional broker operations reuse the existing per-install exact executable/direction rule identity; both rule names are preflighted, the selected direction alone changes, and readback confirms the opposite direction is unchanged. Remove creates no allow rules. Synthetic tests cover idempotence, altered ownership, and preservation of another installation's rule.
- Actual Windows11-Lab ordinary-user fixture passed status neither, block inbound only, block both, remove inbound only, repeat remove inbound, remove outbound, ending with neither. Exact installed broker state was read back each time. The native uninstall preflight verified zero owned block rules remain, while graph/peer reads stayed consistent. The lab-only broker package included the prior tested UI, so the new direction-specific dialog still requires integrated UI validation. No host service or firewall rule was changed.

### History-preserving same-schema native upgrade
- Development upgrade requires the exact existing service identities, operator SID, ETW grant, installed binary hashes, and both services running automatically. Protected administrator-only staging holds only the exact old/new executable copies and records; no history backup or rule deletion. Both services enter demand-start before replacement, then restart and return to automatic after verified replacement. The installation ID and firewall ownership persist.
- Invalid manifest-matched plain-text collector fixture caused Windows SCM error 216 in the lab. The actual updater rolled back all old binary hashes and metadata, restarted both services, and cleaned exact staging. The exact selected historical 30-second interval had identical totals, events and full coverage before/after. A disposable established inbound block retained its exact native rule identity and scope; it was explicitly removed only after verification.
- Interrupted a real valid updater during collector stop transition, using the exact launched lab process. The protected recovery command waited through the pending service transition, restored the previous package and retained the same fixed historical interval and exact fixture rule. A subsequent genuine upgrade replaced the UI binary with the expected different hash, preserved all five installation identity fields and the same historical interval/rule, restored Automatic/Running services, and cleaned staging. Final native preflight confirmed zero owned fixture rules remain. No checkpoint created/restored or physical installation changed.
- This is a same-history-schema development upgrade, not a promise of rollback across an unqualified database migration. A conventional wizard, clean uninstall registration, and explicit version/schema compatibility policy remain release gates.

### Continuous application list, destinations and fast provisional live view
- The Firewall application list is now continuously scrollable and searchable, exact-path alphabetically stable. Visible-detail work is capped at 24 rows per refresh, local metadata is bounded, and recency filters distinguish demonstrated traffic over the last 40 seconds from verified no-attributed-traffic and unknown coverage. Process running/closed status is not inferred. Other/unlisted and unknown-attribution bytes remain explicit. Overview now uses the same bounded executable metadata, includes exact totals/usage sorting, and links to an exact-app destination breakdown. Destinations shows recent observed IPv4/IPv6 peer IPs and TCP/UDP, explicit Other and coverage; no remote name/geolocation lookup or fabricated application protocols.
- A separate read-only memory-only all-app provisional endpoint exposes sparse 250-ms event-time observations after the exclusive verified watermark. Bounded ring of 32 bins, published on existing ~200ms collector poll, no forced ETW flush, persistence or guessed app attribution. Expired or loss-invalidated observations are unavailable; missing bins are not inferred zeros. Verified one-second history, 3-second late-event allowance, exact totals and restart behavior unchanged. Foreground 250ms polling now uses a separate bounded worker from 500ms verified graph/app queries; old collector/other page/closed window do not fabricate or retain provisional data.
- Controlled VM comparison: 18 identical groups (4 TCP/UDP IPv4/IPv6 loopback transfers per group), exact per-app TX/RX 80,216,064 / 80,216,064 bytes and 9,936 events in all three arms. Baseline 37.76s, 0.125 collector CPU seconds, 16.02 MiB peak WS/6.38 MiB private. 500ms preview arm 37.65s, 0.078 CPU seconds, 15.91/6.35 MiB; 70/70 accepted, p95 0.62ms query, changed-bin-set interval p95 1.50s. 250ms arm 37.59s, 0.062 CPU seconds, 15.68/6.38 MiB; 140/140 accepted, p95 0.67ms query, changed-bin-set interval p95 1.00s. No missed polls, malformed replies, overlap violations, guard failures, or collector restarts. Three small clock skew observations in the 250ms probe were excluded from snapshot age percentiles; no nonmonotonic publications. These short low-load CPU timings are noise-level, not a claim that the faster mode reduces CPU usage.
- Newest nonempty delivered bin age p50/p95 1.84/3.09s (500ms) and 1.88/3.13s (250ms) under bursty transfers; publication snapshot age p50/p95 136/217ms and 107/228ms respectively. ETW can deliver asynchronously in one-second buffers and burst spacing affects these ages; neither poll interval implies packets become visible within that period. The separate UI fast path polls at 250ms only on the live unfiltered Overview.
- Full workspace/all-target tests and strict clippy passed; UI smoke tests include headless continuous 100-app list, exact search/selection, recent-activity classification, destination filtering/rendering and provisional watermark/gaps. Separately ran the ignored authenticated read-only peer/graph comparison against the physical installed service: exact all-app, unknown and named peer totals and coverage. Physical services and existing Windows Firewall/GlassWire rules were left unchanged.

- The exact final candidate upgraded on the physical workstation after operator approval. A fixed, fully verified 30-second historical interval matched byte/event/coverage totals before and after; installed UI/collector/broker payload hashes matched the package, retention and firewall policy reads succeeded, both services and prior Windows Firewall/GlassWire remained running. The native window showed live measured one-second bins and real 250ms provisional observations. Initial combined collector/broker/tray working set 45.28 MiB (18.49/17.05/9.74 MiB), foreground 96.65 MiB; no host firewall rule change. The final candidate also completed a real two-open/two-close tray lifecycle in the existing isolated VM with the collector PID unchanged.

### Scoped traffic and compact Overview candidate (2026-12-31)

- ANVIL observation: GlassWire's own control service was responsible for almost the entire difference between the two products' five-minute outbound totals. In a verified 262-second peer window it sent approximately 3.7 MB to loopback and 1.4 KB to a non-loopback destination. The new Network scope excludes explicit loopback only; it is not an Internet-only or NIC-wire accounting mode.
- Additive v4 storage: new scoped rows and classified observation coverage are committed in the same transaction as the legacy all-traffic history. No migration backfill or discarded history. Independent peaks derive from measured non-loopback seconds. Legacy writes remain unclassified; for rare coarser buckets mixing incomplete classified and unclassified data, scoped completeness is a conservative lower bound. Pruning cascades to scoped rows, with a shared physical cap and explicit capacity eviction. Legacy IPC reads remain All; new scoped operations select Network on graph, application, peer, and provisional views.
- Full-year synthetic benchmark (812,736 app samples, all classified non-loopback): 56.88 MiB database, zero WAL after checkpoint, 12.35 MiB peak working set, exact all-tier totals/peaks/coverage after reopening. Earlier single-scope synthetic DB was 28.45 MiB. A separate 2 MiB storage-pressure regression retained exact latest seconds, pruned complete old buckets, remained inside cap, and passed foreign-key checks. These are fixture measurements, not an expected universal annual footprint.
- Existing isolated Windows11-Lab: one synthetic process sent and received exact 7,340,032 bytes per direction (both echo endpoints), of which 3,145,728 were IPv4/IPv6 loopback and 4,194,304 were non-loopback to the guest's own private address. The old executable verified the All totals before upgrade. Candidate verified both scoped graph and exact matching peer windows (7,340,032/4,194,304), no loopback in Network. Actual downgrade to prior binary and ordinary-operator fixture capture succeeded, then re-upgrade preserved the classified four-second fixed window byte/event/peak/coverage totals exactly. Old history and rollback-era samples remained in All with zero classified observation seconds, not fabricated zero traffic. The installer metadata matched its original hash when the two expected payload hashes were substituted back; owned rule group remained empty, both services running Automatic. No checkpoint changes.
- Compact header summary with exact totals and ratio bar, qualified live rate captions, opt-in live details, removal of default developer diagnostics and adaptive list/graph allocation. Actual eframe application entry test (24 synthetic named apps) fit 11 fully visible rows at 1320x900 versus six before, and six at minimum 850x640. Integrated tests and clippy all-targets passed. The actual installed lab native dashboard opened and exited successfully (65.6 MiB working set, 102.1 MiB private allocation at a single sample through the VM renderer). Physical ANVIL upgrade not yet performed.
- Physical ANVIL upgrade was approved and completed: exact candidate collector/broker/UI/tray hashes verified; GlassWire and Windows Defender Firewall remained running. A fixed, fully verified pre-upgrade 30-second All interval matched every prior byte/event/coverage total; Network correctly returned no classified observation seconds there. Both live scope peer/graph reads matched and both provisional feeds were available. The native Overview opened, showed the compact header, default Network-only selection, new classified usage, and a truthful partial-history warning while its five-minute window initially filled. No host firewall rule edits or history deletion.

### Compact inline firewall controls
- Compact application rows replace rule counts and modal block/review controls with color-coded inbound/outbound menus. Current Windows profile/default reads are read-only and run in the ordinary-user foreground worker. Verified multiple active profiles and default outbound allow; four compatible scoped allow exceptions collapse to one app-direction indicator. Foreign denies and partial/mixed profile decisions remain Custom; click Advanced to inspect exact rules. A status badge summarizes scoped permissions, not a guarantee of live WFP authorization.
- Selecting Block or Allow submits exactly one existing directional broker operation immediately; Allow removes only its verified owned block. A full refresh queue reports Busy instead of deferring a change until the tab is reopened. No new privileged endpoint, service binary, global policy, explicit allow rule or local third-party rule change. Rule-known applications are searchable even without recent measured traffic.
- Synthetic UI pointer tests exercised all four exact direction selections, including restoration, without a review modal; state tests cover mixed rules, profile defaults, block-all inbound, verified ownership, and inactive app recovery. Full workspace tests passed and final UI tests/clippy passed. Read-only live profile and exact application summary agreed with the effective store on the physical workstation. No live host rule was changed; the same previously VM-qualified broker binary is retained.

### Single-row firewall and tighter chart autoscale
- Native combo widgets use a painted chevron rather than a font-dependent character. All four pointer-driven direction actions remain verified. The actual rendered compact rows share the same vertical baseline across title, version, dropdown and byte totals at 850 and 1320 point widths; 21 rows fit the 900-point test viewport. Metadata and sparkline work remains bounded to 36 visible rows. Rule/history semantics unchanged.
- Overview axis uses the two actually displayed series after optional smoothing. Decimal ceilings are more closely spaced; quiet 23 B/s samples fit a 25 B/s axis, visible spikes remain within scale, missing samples are excluded, and fractional long-range rates have fractional labels. Raw values, hover and stored totals are unchanged. All 20 UI tests and UI clippy passed.

### Unified application pages and single-scroll lists
- Firewall sorting is deterministic by exact path on ties (name, download, upload, total, measured events and rule status). Overview uses an eight-column compact traffic list with clickable sorts/search, last 40-second mini-graphs, current verified one-second rate and chosen-window totals. Rate computation uses a single authenticated scoped latest-app query; graph worker rotates four visible exact applications per batch, bounded to the visible rows. Latest verified bytes matched 83 individual graph samples in five read-only live comparisons; the latest aggregate query took 51-63ms, versus 1.2-1.5s for 16-17 individual history queries. Missing or unlisted current values are unavailable, not invented zeros.
- Both application lists open one shared detail page and return to the original list; selected history/scope, recent measured endpoints, separate directional controls, path, file version and company, cached local Authenticode publisher/signature status and current process parent inspection. Signed embedded and system catalog fixtures verified locally; revocation is explicitly not checked offline. Parent checks validate lifetimes/exact paths and do not infer historical creator. No DNS lookups or blocked-attempt counts invented. Synthetic pointer tests exercise all four quick-menu requests by exact path via fake channel, no real firewall writes.
- No outer page scrollbar for Overview, Firewall app catalog or Destinations. Compact destination summary and breakdown disclosure keep list scrolling self-contained; Advanced rules have a separate review dialog; selected app and Settings use page scroll. Actual eframe demo entry point fits all three list pages at 850x640, app detail and Back navigation pass, and Overview density passes at 850x640 and 1320x900. All workspace tests and UI clippy passed. No installed host software or rule changed during qualification.

### Existing full Windows block classification
- Added bounded authenticated read-only broker kind 21. Legacy inventory, rule-status request and all mutation methods remain unchanged. Full proof joins exact ID/source/source-type/app/direction against active provider scope; requires enabled block, unrestricted predicate coverage on all profiles, at least one Full enforcement flag, and no flags other than Full/InactiveProfile. Confirm unsupported, partial, invalid or timeout returns false; UI verifies up to four scope candidates per foreground policy refresh, prioritizing visible exact paths and separating proof from ownership. Both menus route an unowned full block to rule review rather than queueing a block/allow mutation. Renamed Admin Status to Enabled.
- Direct provider test verified an existing full native application block on ANVIL and rejected wrong path, direction and source. Actual Windows11-Lab upgrade used the exact candidate broker/UI and previously qualified installer/tray. Ordinary limited LabAdmin authenticated IPC test: broad inbound/outbound mask 3; protocol/port and profile-scoped mask 0; disabled mask 0; mixed broad inbound/scoped outbound mask 1. All four matched, seven disposable exact rules and task removed, evidence retained. No physical firewall rule was changed or checkpoint created/restored. Full workspace tests and clippy passed; UI pointer regressions verify foreign block review queues no mutation.

### Independent native policy loading and paired scope proof (2026-12-31)
- Physical startup diagnosis: standalone traffic-rollup probes with exact graph totals took 187–622ms across five runs; sequential native local/effective inventories (787/780 rules) took 3.18s. Per-rule WMI exact lookup took approximately 0.58–0.91s and association lookup 1.3–1.7s. Serial two-rule proof repeatedly exceeded the shared deadline. Two independent bounded native sessions returned both full proofs in 2.34–2.93s on three read-only paired runs. Generic proof logic only, no path-specific conditions or host rule writes.
- Additive tri-state authenticated method distinguishes proven, known non-full, and indeterminate; legacy boolean method retains safe false fallback. Two process-wide worker permits and a 3.25s reply deadline cap outstanding native provider work; stalled requests cannot publish into later requests. UI uses separate foreground-only policy worker, visible-only proof demand, cached compact inventory, individually expiring 45s proofs, explicit invalidation on edits and changed compact identities, neutral Loading/Unknown before results, and no visible routine diagnostic footers. Traffic-only render is independent of stalled policy query in actual eframe entry test. Overview partial-history banner removed while preserving actual chart gaps and no-history states. Stable list viewport verified.
- Exact native package upgraded only in the existing lab. Ordinary limited operator: broad pair twice mask 3 (proofs 2.056s and 2.020s), port/profile narrowed pair mask 0 (2.053s), disabled rule mask 0, mixed inbound full/outbound scoped mask 1 (2.033s). Zero indeterminate verdicts; all seven temporary exact rules and fixture executables removed; both services and Windows Firewall running. Full workspace tests and strict all-targets clippy passed. Physical install approval pending; no real rule mutation or checkpoint operation.

### Retained mini-graphs and six-second display smoothing
- Real read-only physical sample: 21 exact active paths in five minutes, 46 in one hour, 48 in observed portion of 24h. All 21 recent 40-second per-app graph queries succeeded in a repeat, median 63ms, maximum 376ms. Forty 64-byte measured points per chart use 250KiB raw for 100 apps. Synthetic equivalent cache process measured approximately 332KiB additional private memory for 100 apps and 2.22MiB for 1,000; these are cache-model samples, not measured total native GUI/GPU delta. One-year data query was not qualified in this diagnostic.
- Shared foreground cache implementation retains up to current catalog bound per tab, prunes apps outside the selected eligible interval, preserves compatible range intersections and invalidates scope updates/in-flight mismatches. Last measured chart remains visible while refreshing; per-app actual timestamps and gaps retained. Bounded four requests per second, visible priority and gradual offscreen warm-up. Actual Overview entrypoint with 50 measured fixtures and Firewall list with 100 measured fixtures kept warmed charts across scrolling/searching. Main live one-second display uses a weighted centered six-second span, no added publication delay, unchanged raw values, gaps and coarse-range smoothing; regression covers precise impulse and gap behavior. UI tests 34 passed and strict Clippy passed.
- Exact final package reused the already qualified broker, installer and tray hashes and upgraded the existing lab without new checkpoint. Actual ordinary-user native Firewall and Overview opened and closed, sampled private bytes 102.37 and 101.76 MiB respectively (software renderer); both services and Windows Firewall remained running. Physical deployment pending.

### Bulk native policy snapshot and non-flickering refresh
- The prior pair-by-pair proof exhausted its time budget on ANVIL under simultaneous queries; 45s proof renewal beginning at the expiration instant also flashed Loading. Native policy remains authoritative (not a separate application-owned rule database). Documented Microsoft WMI association classes (https://learn.microsoft.com/en-us/windows/win32/fwp/wmi/wfascimprov/msft-netfirewallrulefilters) provide actual GroupComponent/PartComponent references. Validated all 5,460 associations of 780 effective rows and 42 exact detailed filters for six eligible enabled app blocks; filter objects matched exact ASSOCIATORS results, and strict source/rule identity and unchanged scope parser preserve the proof. Streamed reads retain at most eight native rows at once, bounded identity/association maps and one final response. Native six-rule direct snapshot measured 1.63–1.72s versus 11.94s legacy serial proof; streaming diagnostic peak working set 23.24MiB versus 28.69MiB with retained raw COM rows. These are isolated diagnostic metrics, not service totals.
- Added authenticated read-only bulk kind 23 with strict bounded response, plus asynchronous start/poll kinds 24/25 so slow provider cannot hold the single command pipe. Single-use job token, 10s native deadline, bounded shared worker permits, cancellation on mutation and hard resolution expiry; exact fallback only for unavailable/failed bulk query. Physical direct async handler repeated three times ~1.75s with full six-rule parity. No third-party code or rule state imported. Compact inventory and exact returned identities reconcile before publication; early soft 30-second renewal before hard 45-second proof expiry avoids regular Loading flicker while verified, explicit known changes invalidate immediately, expiration/failure remains neutral Unknown. All 39 UI tests passed including 780-row/six-result reconciliation, slow/expired or stale-generation tests; full workspace and strict Clippy passed.
- Exact final package installed in the existing isolated lab; ordinary limited operator successfully verified duplicate-name broad pair twice (mask3), port/profile-scoped pair(mask0), disabled(mask0), mixed(mask1). Then changed only outbound scope of the same disposable rule ID and verified changed broad result mask1 plus disabled mask0; all seven cases zero Indeterminate. Bulk snapshot ~4.11s, plus ~1.14–1.19s separate compact inventory. Previous synchronous deadline returned a safe error at 3.25s in the VM. Removed all seven disposable rules and executables; all services Running. No physical firewall changes, VM checkpoints, or persistent verdict cache.

### Warm broker policy, per-app paired controls and offline country labels
- Broker-owned authenticated, bounded RAM-only generation combines effective inventory, active profile defaults, exact full-block proofs and verified ownership. Refresh independently at 30 seconds, expire at 45 seconds; invalidate prior to native writes/review and reject discarded generations. UI polls generation without native rescans on reopen; failure remains unknown. Physical prototype catalog 164 KB, cold native read 1.78s. During the first measured 60 seconds of idle guest refreshes, collector 0.071%, broker 0.045%, all WMI providers 0.225% of four-vCPU machine capacity (WMI includes unrelated activity; guest measurement, not physical attribution).
- Exact candidate installed in isolated lab. Ordinary limited client read 497 rules and six proofs; warm initial read 1–52ms, repeat 51ms, unchanged check 50–65ms. Broad, port/profile-scoped, disabled and mixed rules matched expected masks in all five reads. An external same-ID native outbound scope edit was reflected after the scheduled refresh: full pair became inbound only, no indeterminate results; removed all seven disposable rules and fixture executables. Ordinary native Firewall and Overview windows opened and closed, private memory approximately 101.4/100.4 MiB in the software-rendered guest. Collector, broker and Windows Firewall remained running.
- Per-app Block both directions uses existing paired request with exact readback and rollback on ordinary partial failure, not global firewall shutdown. Profile-limited and restrictive/conditional labels identify relevant active network profile or rule-scope condition, with Advanced details for exact ports/addresses/services. No app name hardcoded.
- Pinned DB-IP Country Lite offline foreground-only database, approximately 7.33 MiB embedded, separate CC BY 4.0 attribution; special/local addresses classified before lookup. Country labels and filtering in Destinations and app details, no external IP queries or persisted enrichment. DNS and Ask to Connect remain separate. Full workspace tests passed (including 47 UI tests), strict all-targets Clippy passed. No physical policy mutation or VM checkpoint.

### Passive DNS names for retained endpoint rows
- Controlled DNS Client event 3008 v0 fixture under guest administrator and LocalService: successful A and AAAA, exact caller PID and raw QPC, status/type uint32, Unicode query/result; 2 events, zero loss. No TTL field or independent answer-owner metadata. Direct results are semicolon-terminated addresses; CNAME records use "type: 5 canonical.name;" before addresses. Malformed/unsupported records and unknown resolvers remain IP-only.
- Enabled only the event-ID-filtered DNS provider on the existing owned manifest service logger; optional provider failure leaves normal collector available, no ACL or privilege change. Bounded 2,048 memory-only observations, 30s event-time correlation against exact manifest process lifetime, repeated/multiple-name handling, fail-closed on optional overflow or late metadata, optional annotations on already-retained minute/peer rows only. No queries to DNS/PTR services, no persisted name history, no packet payload inspection; label remains observed evidence rather than identity.
- Backward-compatible new read kinds 14/15 return original conserved peer rows plus bounded sparse name evidence. Original service responses remain available to older/new clients. Destinations and application detail show an independent Observed DNS column and keep IP, country, and exact totals; search includes observed names.
- Two exact packages installed only in the existing disposable guest, including the final CNAME-capable build. Ordinary interactive LabAdmin used fixed loopback DNS resolver and four TCP peers: A and AAAA mapped to original query name, another query sharing the address produced ambiguous, and an unmapped peer remained unknown. All four 16,384-byte fixtures on both direct and CNAME runs matched expected labels and exact independent graph totals; all services Running. Unit tests and strict all-targets Clippy passed, no host install or checkpoint operation.

### Shared window, retained country map, custom chrome and observed-name details
- Shared offline classifier uses the same pinned country data in both binaries, bounded 4,096-entry ephemeral IP cache and country-only aggregates. At most 512 identifiable app-country combinations per finalized second, with exact per-app Unknown and Loopback residuals inside the 8,192-row optional enrichment envelope. No retained raw addresses or names. Additive v4 optional rows share base usage/coverage foreign keys and retention tiers; country-first pressure relief, no fabricated backfill; ordinary base writes can retry without optional detail after a country transaction failure.
- Representative synthetic benchmark: baseline 58.68 MiB / 914,400 retained base rows; country-enabled 87.44 MiB / 1,073,520 country rows; all original base rows remained. Complete country coverage of all measured seconds in 1h / day / month / year windows (3,600 / 20,160 / 61,920 / 69,984 observed seconds); selected-app and overall byte conservation exact. Optimized queries 10 / 79 / 156.8 / 68.5 ms; ingestion 10.93s, peak working set 13.76MiB. Separate bounded country caps 150k / 300k / 650k / 350k per tier and base-pressure protection.
- Country map + flags total 298,698 bytes compressed assets. Pinned, licensed Natural Earth 50m map units and MIT flag-icons, local map texture/palette and exact ISO selection, no runtime network. Native synthetic screenshot verifies map, flags, selected-country strip and exact country filter badge in the endpoint view; raw endpoints still five-minute only. Shared timeframe/scope/totals and compact readable windows at 850x640 and 1320x900.
- Exact first integrated collector upgraded guest with preexisting app history, matched identical 30-second graph and correctly showed zero older classified coverage with all older bytes explicitly unclassified. Four 16,384B controlled DNS/CNAME peers still matched; new overall and network country totals conserved measured graph (including 66,102B each-direction exact loopback), and downgrade/reupgrade to previous DNS binary preserved the exact country response. Final integrated candidate preserves a second prior 30-second interval and country rows exactly; literal two-name DNS ambiguity fixture now verifies both names via new bounded query; 300s of live country history accounted exactly in both scopes.
- Native guest window explicitly verified custom maximize, restore, double-click, drag, edge resize, minimize, foreground close; collector, broker, Defender Firewall remained Running. Fast edge movement fixed by hit-testing press coordinates rather than last hover. Same chrome code retained in final DNS-name candidate. Verified actual native map selection and exact US filter visually; selection details repositioned to avoid clipping at compact heights.
- Full workspace tests passed: 77 collector, 52 history, 53 UI, 12 IPC, 3 shared geo; strict all-targets Clippy passed. No physical rule changes, no VM checkpoint operation.

## Restricted SQLite temporary storage and stopped-collector recovery

The collector keeps SQLite disk-backed temporary storage. Windows denies the
restricted LocalService token access to its ordinary account temporary folder.
A native isolated service fixture reproduced SQLITE_CANTOPEN (14) on a
large application-total query and pruning an expired one-second history tier.
Redirecting TMP and TEMP only inside that process to its protected directory
allowed the identical workload to succeed.

The installer creates the protected history subdirectory sqlite-scratch.
The collector verifies its owner, ACL and non-reparse type before opening
SQLite. The normal history inventory allows only the established regular
files and this single directory. Upgrade/uninstall never delete arbitrary
scratch contents: after stopping the service, the scratch directory must
be empty. No system-wide environment variables or access grants change.
An automatic, exact-identity collector may be stopped when upgrading;
the broker must still run, and an unresolved trace lease refuses recovery.

Native qualification: build the sqlite_recovery_seed and
sqlite_recovery_probe examples. In an isolated Windows lab, stop the original
collector cleanly, hold the lab-only database files aside, and seed a new
synthetic file using the seed example. Install the synthetic file with the
same protected history ACL. With the collector stopped and broker running,
validate and run the exact candidate upgrade. Using the configured
unprivileged operator, run the probe with the printed synthetic start/end
bounds. It must verify 230,400 app samples, 64 apps, 3,600 complete seconds,
exact totals in both traffic scopes, and 30 newly verified live seconds.
Stop the collector, remove only the synthetic database files, restore the
original lab database and restart. Verify running-service upgrade and
uninstall validation without changing any actual firewall rules.


### Shared graph range selection

A fixed historical window is shared by the traffic chart, app detail,
Firewall totals and country map. The graph locks its displayed interval
during drag so the live tail cannot move the target. The manual date-time
editor is local-time aware and rejects nonexistent and ambiguous DST
timestamps; when retained bins require alignment it shows the actual
selection before accepting. The ordinary rolling presets clear a fixed
selection. Recent endpoints and mini-graphs remain independently recent.

Native staged UI demo qualification on a limited Windows test account
passed drag, fixed-window refresh, shared cross-view selection, visible
date fields, reapplying the interval, and restoring 5-minute Live.
Seventy-two UI tests and strict Clippy passed before the combined rollout.

### Ask to Connect isolated native gate qualification

An isolated WFP gate with installation-derived identities, persistent
paired IPv4/IPv6 ALE connect filters, soft known-app permits and an exact
null package SID condition (non-AppContainer only) passed 40 real transfer
assertions against a controlled high loopback port. Both known and unknown
same-basename applications passed before activation. Known remained
allowed; unknown was denied before payload delivery for TCP/UDP and
IPv4/IPv6. Explicit allow and revoke took effect, an independent
lower-priority block still denied the gate-approved app, and disabling
restored connectivity. The persistent test survived the gate writer's
exit. All exact fixture objects were removed. A read-only native
connect/receive-accept scan identified existing app identities including
System, without needing a synthetic Windows rule for that identity.
No policy defaults were changed. The null package SID condition is
natively read back, but AppContainer network traffic is not yet a separate
end-to-end runtime test. Larger production-scope mode qualification,
broker/UI and unattended recovery are separate checks.

### Combined native desktop Ask qualification

The final release candidate was upgraded in Windows11-Lab and its installed
binary hashes verified. A reviewed native app baseline was checked again
inside the same WFP transaction that enabled the gate. A limited interactive
operator proved an existing path still connected over a real LAN TCP echo,
a new app was denied before reaching the peer, and its standalone prompt
opened. Dismiss suppressed repeat notification without allowing traffic;
a distinct app reopened the prompt. Allow restored the first app's exact
1 MiB echo; Block persisted an exact Windows outbound deny for the second.
With the firewall broker stopped, known and approved apps still connected,
while the explicit block and a newly attempted app remained denied. Broker
restart preserved the results; switching Ask off retained the explicit deny,
and removing only that owned rule restored its connection. An independently
armed SYSTEM recovery task and installer verification confirmed the gate
inactive, zero owned test blocks and all three services running. No host
firewall, policy defaults or checkpoint changes. The new full desktop gate
was tested across broker stop/restart, not a separate guest reboot; earlier
isolated persistent gate tests covered process exit. AppContainer runtime
traffic remains a separate qualification. All 268 automated tests passed
(14 environment-specific tests ignored), with strict all-target Clippy.

The calendar picker replaces typed date-time strings with independent Start
and End month grids, previous/next month navigation and keyboard-editable
24-hour fields with individually accessible up/down buttons. Stepping carries
across adjacent time fields and dates; leap-day and calendar-boundary tests
pass. Existing timezone/DST rejection and retained-bin alignment remain
unchanged. The exact UI-only release was exercised in Windows11-Lab demo
mode: date selection, month navigation, six time-step buttons, one-second
applied change, manual confirmation, drag, shared views and rolling preset
all passed. 85 UI tests passed (5 environment-specific ignored), strict UI
Clippy passed; no collector or firewall code changes.

### Pinned-range presentation and responsive header

The range editor now uses the application modal/palette, exact aligned date
and hour/minute/second rows, and only actionable invalid or adjusted-range
notices. The calendar remains keyboard accessible; exact date/time selection,
invalid future dates and stepping were exercised in the native demo.

Rolling presets explicitly label live rates and traffic. Pinned ranges show
historical app sparklines and average rates from the selected window; gaps
are not treated as zero (only verified observed seconds are averaged, and
unverified observations suppress the average). Firewall traffic/activity
uses the pinned interval while rule controls continue to show actual current
Windows policy. Recent endpoint detail remains separately recent. Historical
sparklines request exact bounds, choose compatible coarser bins when possible,
compact to at most 96 display samples per app, and do not refresh cached
pinned charts on a live timer. Scope/range changes invalidate historical
caches and stale results. The foreground worker is still bounded at four
queries per batch and 101 cached charts.

ANVIL read-only qualification matched all 12 selected app byte/event totals
against exact per-app graphs (six each for five-minute and 24-hour windows;
373 ms and 377 ms respectively). Native demo verified live and historical
headers, firewall view, date modal, pinned range through resize, and rolling
preset restoration. The final exact UI was visually checked at 984x688 and
850x640. Headless geometry regressions passed at 850, 984, 1320 and 1920
pixels, confirming the reserved right-side totals card never covers the
scope selector and rule dropdowns end at their zebra stripes. 90 UI tests
passed, six environment-specific tests ignored (one explicitly run on
ANVIL), strict UI Clippy passed. No service binary or Windows firewall
changes were made.

Follow-up: the Overview RULE heading now uses the dropdown's exact shared
maximum width and right-edge anchor, with left-aligned heading text. The
four-width eframe regression verifies both the heading's left edge and
actual dropdown right edge; 90 UI tests and strict UI Clippy passed.

### DNS coverage and privacy controls

- Strong DNS names remain same-process observations within 30 seconds, with original ambiguity rules. A separate bounded IP/name hint cache adds cross-process or saved *Possible* names without asserting endpoint identity. Default memory-only 15 minutes, maximum 4,096 names (at most eight per IP); optional 24-hour/7-day saved cache, no per-connection DNS history. Off stops DNS event decoding and clears both published and durable names; policy changes use authenticated compare-and-set. Cache and policy live separately from the ordinary traffic database.
- The native restricted collector accepted all four existing A/AAAA/CNAME/ambiguity/unknown fixtures, plus a distinct-process loopback connection as Possible; the independent graph and endpoint byte totals matched. Optional saved fixture mapping survived a real service restart. Off removed every name from the saved file, suppressed endpoint labels before and after a service restart, and memory-only was restored. No ANVIL preferences changed.
- PTR is off by default. Only the foreground endpoint worker can request a public-IP PTR through the configured Windows resolver after rechecking the current opt-in. No private/special addresses, third-party HTTP lookup, background scan or persisted PTR data. One request in flight, bounded queue/cache, rate-limited with negative caching. A controlled public PTR fixture returned a valid zero-TTL name; the final UI keeps this as a last-lookup observation for 15 seconds, not authoritative DNS identity.
- Final native UI in the isolated guest: compact History and DNS Privacy cards; opt-in checkbox and Apply button enabled PTR, then disabled it again through the authenticated settings interface. All services remained running; collector and broker combined private bytes were about 9.2 MiB in that snapshot. All 280 non-ignored tests passed and strict all-targets Clippy passed.
