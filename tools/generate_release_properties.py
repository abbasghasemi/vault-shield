#!/usr/bin/env python3
"""Generate per-release VaultShield Gradle properties without writing a file."""

from __future__ import annotations

import argparse
import re
import secrets


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--signer-sha256", required=True,
        help="SHA-256 digest of the production app-signing certificate")
    args = parser.parse_args()
    signer = re.sub(r"[^0-9a-fA-F]", "", args.signer_sha256).lower()
    if not re.fullmatch(r"[0-9a-f]{64}", signer):
        parser.error("--signer-sha256 must resolve to exactly 64 hexadecimal characters")

    print("# Keep these values outside source control; rotate them for each release line.")
    print(f"vault.nativeSeed={secrets.token_hex(32)}")
    print(f"vault.buildSalt={secrets.token_hex(32)}")
    print(f"vault.signerSha256={signer}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
