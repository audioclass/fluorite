# fluorite

A lightweight, open-source network monitor and firewall for Windows, built in Rust.

**Status:** Early engineering prototype. Not a firewall yet; do not replace existing protection.

fluorite aims to make network activity understandable without leaving a large graphical application in memory. It uses Windows-native facilities, keeps data local, and will work alongside Windows Defender Firewall.

See [requirements and milestones](docs/requirements.md) and [validation plan](docs/validation.md).

## Development

Windows x64, stable Rust (MSVC toolchain), Windows SDK.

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

The probe reports raw ETW byte fields, bounded endpoint/PID key counts, loss counters and process memory/CPU. It does not print live addresses, paths, or PIDs. The controlled test compares the same endpoints and test process PIDs against known application byte counts; any mismatch is reported as unqualified. ETW byte semantics and orientation are not assumed correct until measured. PID lifetime attribution, persistent history, UI and filtering are future steps.

## License

Apache-2.0. This is an independent implementation, not a fork of another firewall.
