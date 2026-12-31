# Offline country estimates

fluorite's optional country labels are approximate IP geolocation, not a
claim about the physical server, owner, identity, user, or intended website.
CDNs, VPNs, anycast addresses and stale data can produce misleading labels.
Private and special-use addresses get local-purpose labels, not countries.

The shared classifier is used by the collector and foreground UI. It does
not contact DB-IP, a resolver, an analytics provider or any other remote
service. A source-only build without data classifies public countries as
Unknown. Only aggregate per-application country buckets and coverage are
retained with traffic history, not raw IPs, DNS names or a copy of the
geolocation database. Existing history has no invented country backfill.
There is no automatic download or update; future releases may bundle new data.

## Attribution and licensing

IP country estimates derived from [DB-IP IP to Country Lite, December 2026](https://db-ip.com/db/download/ip-to-country-lite),
licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
Original data includes material from [GeoNames](https://www.geonames.org/about.html),
also CC BY. Data is provided without warranty. fluorite transformed the
original range CSV into a compact read-only partition of country-code
indices and IP range starts; this is modified data. The database is not
covered by fluorite's Apache-2.0 source-code license, and the authors are
not endorsing fluorite. Attribution is displayed in the UI when present.
See [DB-IP terms](https://db-ip.com/tos.php) for source acknowledgment and [FAQ](https://db-ip.com/faq.php)
for its country code conventions, including ZZ (unknown) and XK (Kosovo).
Country names are resolved locally through Windows NLS.

## Reproducible build preparation

An ordinary build needs no download. To prepare an optional release data
asset, deliberately download the public pinned CSV to a temporary directory
and run the local converter. From the repository root, for example:

```powershell
New-Item -ItemType Directory -Force .local/geo | Out-Null
curl.exe --fail --location --output .local/geo/dbip-country-lite-2026-12.csv.gz https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz
python tools/prepare-country-data.py .local/geo/dbip-country-lite-2026-12.csv.gz
cargo build --release -p fluorite-ui -p fluorite-collector
```

The converter verifies length and the pinned SHA256 of the decompressed CSV.
The supplier's published decompressed MD5 is
`5e117aaaf41be5df502c02ca224088d0`, SHA-1
`54e57bdfda449e0be2dc91c3331e1a6aa6f5d7ac`. These matched the downloaded
data during verification; SHA256
`e6737dffa9fa0b5586ae25ccfebfd8fcc3d81bcc85e842735d414495a1c50fa0` is our
pin for reproducibility, not a supplier signature. The deterministic packed SHA256 is
`8356a6b5a592e6ef37a4439f69d769d99ce2414d1c06d81e4faf2dfca59420d6`.
The converter verifies this too; the build script checks length and a noncryptographic fingerprint
against the expected prepared file to catch accidental changes. The converter checks
one complete, ordered, nonoverlapping partition for each address family;
an explicit ZZ range encodes unknown. The UI build script validates the
prepared compact file before embedding it and verifies its approved version.
No data file belongs in Git. Keep only the prepared file for subsequent
data-enabled builds, and discard the downloaded archive after conversion.
Removing the prepared file causes future source-only builds to omit it.
The installed binaries contain shared read-only embedded data, avoiding a
separate database file or installation privilege change. Collector lookups
use a bounded ephemeral IP cache; only country aggregates reach SQLite.

For future data versions, review upstream licensing, validate download
and partition, update the pinned release, converter, tests and attribution,
then bundle as part of a trusted app release. Never fetch individual
destination IPs to obtain country labels.

Special-use classifications conservatively precede lookup and are based on
[IANA IPv4](https://www.iana.org/assignments/iana-ipv4-special-registry)
and [IANA IPv6](https://www.iana.org/assignments/iana-ipv6-special-registry)
special-purpose registries. Even globally reachable special-purpose or
translated addresses may be labeled Reserved/special-purpose instead of
assigned a country to avoid implying physical location. Source-only local
labels remain available.
