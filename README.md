# fluorite

A lightweight, open-source network monitor and firewall for Windows, built in Rust.

**Status:** Early engineering prototype. Not a firewall yet; do not replace existing protection.

fluorite aims to make network activity understandable without leaving a large graphical application in memory. It uses Windows-native facilities, keeps data local, and will work alongside Windows Defender Firewall.

See [requirements and milestones](docs/requirements.md) and [validation plan](docs/validation.md).

## Development

Windows x64, stable Rust (MSVC toolchain), Windows SDK.

```powershell
cargo test --workspace --locked
cargo build --workspace --release --locked
```

The initial collector is a bounded, time-limited diagnostic; no persistent service, drivers, or firewall changes are installed.

## License

Apache-2.0. This is an independent implementation, not a fork of another firewall.
