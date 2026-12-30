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
