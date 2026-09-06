#!/usr/bin/env python3
"""Fail when protected plaintext is still present in an APK entry."""

from __future__ import annotations

import argparse
import sys
import zipfile
from pathlib import Path

DEFAULT_PATTERNS = (
    b"VAULT_SHIELD_TEST_MARKER_9f61e71c",
    b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAs6bvNy0b2KvS9Und4SkJ",
)

BRAND_PATTERNS = (
    b"VaultShield",
    b"vaultshield",
    b"VaultString",
    b"VaultValue",
    b"dev/vaultshield",
    b"ValueShield",
    b"ValueSheild",
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Scan uncompressed APK entries for forbidden protected strings.")
    parser.add_argument("apk", type=Path)
    parser.add_argument(
        "--forbidden", action="append", default=[],
        help="UTF-8 text that must not occur; repeat for multiple values")
    parser.add_argument(
        "--forbidden-file", action="append", type=Path, default=[],
        help="UTF-8 file with one forbidden value per non-empty, non-comment line")
    parser.add_argument(
        "--no-defaults", action="store_true",
        help="do not scan for the sample RSA prefix and audit canary")
    parser.add_argument(
        "--forbid-brand", action="store_true",
        help="also reject readable library names; intended for minified release APKs")
    parser.add_argument(
        "--allow-missing-native", action="store_true",
        help="do not require at least one lib/*/libn0.so entry")
    return parser.parse_args()


def load_patterns(args: argparse.Namespace) -> list[bytes]:
    values: list[bytes] = [] if args.no_defaults else list(DEFAULT_PATTERNS)
    if args.forbid_brand:
        values.extend(BRAND_PATTERNS)
    values.extend(item.encode("utf-8") for item in args.forbidden)
    for path in args.forbidden_file:
        for line in path.read_text(encoding="utf-8").splitlines():
            value = line.strip()
            if value and not value.startswith("#"):
                values.append(value.encode("utf-8"))
    values = list(dict.fromkeys(values))
    if not values:
        raise SystemExit("No forbidden patterns were supplied")
    if any(not value for value in values):
        raise SystemExit("Empty forbidden patterns are not allowed")
    return values


def scan_entry(stream, patterns: list[bytes]) -> set[bytes]:
    found: set[bytes] = set()
    overlap = max(len(pattern) for pattern in patterns) - 1
    tail = b""
    while True:
        block = stream.read(1024 * 1024)
        if not block:
            break
        window = tail + block
        for pattern in patterns:
            if pattern in window:
                found.add(pattern)
        tail = window[-overlap:] if overlap > 0 else b""
    return found


def main() -> int:
    args = parse_args()
    patterns = load_patterns(args)
    if not args.apk.is_file():
        print(f"APK not found: {args.apk}", file=sys.stderr)
        return 2

    matches: list[tuple[str, bytes]] = []
    native_entries = 0
    try:
        with zipfile.ZipFile(args.apk) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                if info.filename.startswith("lib/") and info.filename.endswith("/libn0.so"):
                    native_entries += 1
                encoded_name = info.filename.encode("utf-8", errors="surrogateescape")
                for pattern in patterns:
                    if pattern in encoded_name:
                        matches.append(("<entry-name>", pattern))
                with archive.open(info) as stream:
                    for pattern in scan_entry(stream, patterns):
                        matches.append((info.filename, pattern))
    except zipfile.BadZipFile:
        print(f"Not a valid APK/ZIP: {args.apk}", file=sys.stderr)
        return 2

    if not args.allow_missing_native and native_entries == 0:
        print("FAIL: libn0.so is missing from the APK", file=sys.stderr)
        return 1
    if matches:
        print("FAIL: protected plaintext remains in the APK:", file=sys.stderr)
        for entry, pattern in sorted(matches):
            preview = pattern.decode("utf-8", errors="backslashreplace")
            print(f"  {entry}: {preview[:120]}", file=sys.stderr)
        return 1

    print(
        f"APK audit: PASS ({len(patterns)} patterns; "
        f"{native_entries} native ABI entries)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
