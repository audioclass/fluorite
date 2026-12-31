# Offline world map and flag atlas

These checked-in generated assets require no runtime network, external font, image decoder, or browser. They do not change the IP-country database or the collector.

## Provenance

- **Country geometry:** Natural Earth **v5.1.2**, Git commit f1890d9f152c896d250a77557a5751a93d494776, 1:50m admin-0 **map units** GeoJSON. Natural Earth vector data is public domain: https://www.naturalearthdata.com/about/terms-of-use/
  - Exact source: https://raw.githubusercontent.com/nvkelso/natural-earth-vector/f1890d9f152c896d250a77557a5751a93d494776/geojson/ne_50m_admin_0_map_units.geojson
  - SHA-256: b8d421aca6e9e08e8cdf09cc26af111cc3e0deba4fe915611d58ade71e8a4db0
  - Modified to an Equal Earth projected 1400x700 ID raster; even-odd polygon fills preserve holes. Uses Natural Earth's ISO_A2_EH (falling back to ISO_A2), groups duplicate country codes, and retains source label anchors for subpixel map units. Unassigned geometries are neutral land. Natural Earth depicts de facto cartographic boundaries and map-unit names; this is not a political statement, legal territory map, or a precise IP location.
- **Flag artwork:** lipis/flag-icons **v7.5.0**, Git commit 7aa5b2bdddd570ece62c812c0cb588ccdc099e2e. MIT licensed. The upstream license is included verbatim in LICENSE.flag-icons. SVGs were downsampled to 32x24 pixels into a single RGBA atlas.
  - Exact source: https://codeload.github.com/lipis/flag-icons/zip/7aa5b2bdddd570ece62c812c0cb588ccdc099e2e
  - SHA-256: 85eb978343013df612ac9afcec2f51c42d280fd1ba33028f3fa9bd4cceab1903
  - License: https://github.com/lipis/flag-icons/blob/7aa5b2bdddd570ece62c812c0cb588ccdc099e2e/LICENSE

## Regeneration

Download the two pinned input files above as map.geojson and flags.zip. Run Python 3.10+ and an available Microsoft Edge/Chromium headless executable (no third-party Python packages):

    python crates/ui/assets/geo-map/prepare.py --map map.geojson --flags flags.zip --edge "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"

The generator verifies both pinned sources first. Geometry rasterization is deterministic Python; flag rasterization uses an isolated offline headless Chromium canvas. Exact pixel colors may vary slightly by renderer version. No browser is used by fluorite or required at build/runtime.

countries.bin contains 247 ISO codes, label anchors, exact raster pixel counts and RLE country IDs. flags.bin contains 257 codes and RLE RGBA pixels. Parsers validate sizes, bounds and duplicate codes. Countries smaller than a few pixels are available as interactive markers or fallback list entries; unknown codes never invent locations. Omitted traffic is not an assertion of zero traffic.