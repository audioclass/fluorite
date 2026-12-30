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
