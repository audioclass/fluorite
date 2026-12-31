#!/usr/bin/env python3
"""Prepare deterministic, local-only DB-IP country data for a fluorite build.

This tool does not download anything. Only the pinned source is accepted.
"""
import argparse
import csv
import gzip
import hashlib
import io
import ipaddress
import os
import pathlib
import struct
import tempfile
import unittest

RELEASE = "2026-12"
CSV_SHA256 = "e6737dffa9fa0b5586ae25ccfebfd8fcc3d81bcc85e842735d414495a1c50fa0"
CSV_BYTES = 31081833
PACKED_SHA256 = "8356a6b5a592e6ef37a4439f69d769d99ce2414d1c06d81e4faf2dfca59420d6"
COUNTS = {4: 366769, 6: 344474}
MAGIC = b"FGEO1\0\0\0"
ROOT = pathlib.Path(__file__).resolve().parents[1]
OUTPUT = ROOT / ".local" / "geo" / "dbip-country-lite.bin"


def encode(source):
    """Encode complete disjoint ordered partitions; reject omitted gaps."""
    rows = {4: [], 6: []}
    previous_end = {4: -1, 6: -1}
    for line in csv.reader(source, strict=True):
        if len(line) != 3:
            raise ValueError("Country row has wrong field count")
        start, end = map(ipaddress.ip_address, line[:2])
        code = line[2]
        if len(code) != 2 or not code.isascii() or not code.isalpha() or code != code.upper():
            raise ValueError("Invalid country code")
        if start.version != end.version:
            raise ValueError("Mixed address families")
        family, a, b = start.version, int(start), int(end)
        if a != previous_end[family] + 1 or b < a:
            raise ValueError("Gap, overlap, backward, or duplicate range")
        rows[family].append((a, code))
        previous_end[family] = b
    for family, width in [(4, 4), (6, 16)]:
        if previous_end[family] != 2 ** (8 * width) - 1:
            raise ValueError("Database does not cover a complete address family")
    codes = sorted({code for family in rows.values() for _, code in family})
    if len(codes) > 255:
        raise ValueError("Too many country codes for one-byte index")
    indices = {code: index for index, code in enumerate(codes)}
    result = bytearray(MAGIC + RELEASE.encode("ascii") + b"\0")
    result.extend(struct.pack("<III", len(rows[4]), len(rows[6]), len(codes)))
    result.extend("".join(codes).encode("ascii"))
    for family, width in [(4, 4), (6, 16)]:
        for address, code in rows[family]:
            result.extend(address.to_bytes(width, "big"))
            result.append(indices[code])
    return bytes(result), {family: len(items) for family, items in rows.items()}


def prepare(path):
    # gzip format has bounded expansion; parse no unverified source.
    with gzip.open(path, "rb") as f:
        raw = f.read(CSV_BYTES + 1)
    if len(raw) != CSV_BYTES or hashlib.sha256(raw).hexdigest() != CSV_SHA256:
        raise ValueError("Dataset does not match the pinned decompressed release SHA256 and size")
    data, counts = encode(io.StringIO(raw.decode("utf-8")))
    if hashlib.sha256(data).hexdigest() != PACKED_SHA256:
        raise ValueError("Unexpected deterministic packed checksum")
    if counts != COUNTS:
        raise ValueError("Unexpected range counts")
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=OUTPUT.parent, delete=False) as f:
            temp = pathlib.Path(f.name)
            f.write(data)
        os.replace(temp, OUTPUT)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)
    print(f"Prepared {RELEASE}: {len(data)} bytes, {sum(counts.values())} ranges")
    print(f"Packed SHA256 {hashlib.sha256(data).hexdigest()}")


class ConverterTests(unittest.TestCase):
    def test_valid(self):
        data, counts = encode(io.StringIO("0.0.0.0,0.255.255.255,ZZ\n1.0.0.0,255.255.255.255,US\n::,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,ZZ\n"))
        self.assertEqual(counts, {4:2,6:1})
        self.assertEqual(data[:8], MAGIC)

    def test_gap_overlap_and_family(self):
        for src in [
            "0.0.0.0,0.255.255.255,ZZ\n1.0.0.1,255.255.255.255,US\n",
            "0.0.0.0,1.0.0.0,ZZ\n1.0.0.0,255.255.255.255,US\n",
            "0.0.0.0,::,US\n",
            "0.0.0.0,255.255.255.255,uS\n",
            "1.0.0.0,255.255.255.255,US\n",
        ]:
            with self.subTest(src=src), self.assertRaises(ValueError):
                encode(io.StringIO(src))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("source", type=pathlib.Path, nargs="?")
    cli.add_argument("--self-test", action="store_true")
    args = cli.parse_args()
    if args.self_test:
        unittest.main(argv=[__file__])
    elif args.source is None:
        cli.error("provide the pinned local .csv.gz path")
    else:
        prepare(args.source)
