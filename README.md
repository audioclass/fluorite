# fluorite

A lightweight, open-source network monitor and firewall for Windows, built in Rust.

**Status:** Early engineering prototype. Native collector and firewall control primitives are qualified in a disposable VM; the native GUI and standalone native tray are development previews. Do not replace existing protection yet.

fluorite aims to make network activity understandable without leaving a large graphical application in memory. It uses Windows-native facilities, keeps data local, and will work alongside Windows Defender Firewall.

See [requirements and milestones](docs/requirements.md) and [validation plan](docs/validation.md).

## Development

Windows x64, stable Rust 1.95 or newer for the full GUI workspace (MSVC toolchain), Windows SDK. The collector/history/IPC/tray crates retain their 1.89 minimum.

```powershell
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --release --locked
.\target\release\fluorite-collector.exe traffic-test
```

The traffic-only test uses two processes and four loopback transfers (TCP and UDP, IPv4 and IPv6). No Internet connections or actual user traffic are needed.

In an elevated PowerShell, run these **diagnostics only**:

```powershell
.\target\release\fluorite-collector.exe self-test
.\target\release\fluorite-collector.exe capture 30
```

These start a uniquely named real-time ETW system session, count documented version-2 TCP/UDP send/receive events, and stop their owned session on normal completion. No driver, service, firewall changes, or trace files are installed. Forced process termination is not a supported shutdown method for this proof of concept; allow the bounded test to finish. An access-denied error means the process lacks the needed ETW privileges, not that Windows Firewall must be disabled.

The probe reports raw ETW byte fields, bounded endpoint/PID key counts, loss counters and process memory/CPU. It does not print live addresses, paths, or PIDs. The controlled test compares the same endpoints and test process PIDs against known application byte counts; any mismatch is reported as unqualified. ETW byte semantics and orientation are not assumed correct until measured. The optional process-lifetime diagnostic passes synthetic regressions, live startup and short-lived process fixtures, and a bounded ordinary-traffic audit. Full executable paths passed the controlled Unicode-path fixture and the bounded ordinary-traffic audit. The continuous collector also passed an end-to-end scratch-database test with exact bytes and application totals. Durable service recovery, authenticated IPC and native filtering have since passed VM tests; see the validation record. The main UI and tray remain development previews.

## Multi-resolution history foundation

The new timeline store records finalized one-second app measurements and
keeps four fixed resolutions: 1 second for 1 hour, 5 seconds for 24 hours,
1 minute for 30 days, and 1 hour for 366 days. The total retention horizon
is adjustable (one hour to one year); current disk and per-tier row limits
remain independent safeguards. The actual collected and retained coverage is
reported separately from the desired policy. A graph query uses a single
compatible retained tier, includes observed peaks and coverage, and never
fabricates data at a finer resolution. Visual interpolation belongs only
in the eventual presentation layer.

```powershell
cargo run -p fluorite-history --example timeline_bench --release --locked
```

This is a synthetic full-horizon sizing and graph-conservation fixture,
not a continuous live monitoring test. Separately, the bounded streaming
diagnostic persists real records only in a disposable local database and
removes it after verification. The earlier minute-only store remains an isolated regression
baseline and is not silently converted to the new format.

## Minute-only prototype history foundation

```powershell
cargo run -p fluorite-history --example history_bench --release --locked -- --worker
```
This creates a disposable synthetic database, exercises bounded writes and paged queries, verifies retained totals and removes its own test data. It does not collect or persist live network history.

## License

Apache-2.0. This is an independent implementation, not a fork of another firewall.

## Continuous collector diagnostic

From an elevated terminal, the following finite diagnostics create their own
ETW session and disposable local history. They make no firewall or service
changes and never print executable names, raw paths, PIDs or destinations.
Do not interrupt the test by killing it; allow its bounded run to finish.

```powershell
.\target\release\fluorite-collector.exe identity-test
.\target\release\fluorite-collector.exe stream-test 15
.\target\release\fluorite-collector.exe stream-load 60 64
.\target\release\fluorite-collector.exe stream-capture 120
```

The live pipeline remains a validation diagnostic, not an installed daily
driver. If event loss, a late event, clock correction or capacity exhaustion
occurs, the test fails and its scratch history is discarded. Observed
bytes are written provisionally until ETW health checks confirm their
coverage; durable gap and abrupt-epoch recovery are also validated on
scratch databases. Production service ownership, restart, access control,
and UI remain to be qualified.

## Native UI development preview

The `fluorite-ui` process uses egui with the native Glow renderer, default fonts and accessibility, not an embedded browser or background UI runtime. It exits when the window closes. The GUI reads typed and bounded responses using the same pinned shared IPC crate as the installed-service qualification client. To inspect the layout without installing a service or changing firewall rules:

    cargo run -p fluorite-ui --release --locked -- --demo

Demo data is clearly marked and does not originate from the network or the installed rule stores. The normal mode queries the authorized collector; unavailable and incomplete data are explicitly represented. Rule list/editing UI, tray, retention settings, production Ask to Connect mode and installer still require integration and qualification.
