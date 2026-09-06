#!/usr/bin/env python3
"""Black-box tests for audit_apk.py using temporary APK/ZIP fixtures."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

SCRIPT = Path(__file__).with_name("audit_apk.py")
CANARY = b"VAULT_SHIELD_TEST_MARKER_9f61e71c"
RSA_PREFIX = b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAs6bvNy0b2KvS9Und4SkJ"


class AuditApkTest(unittest.TestCase):
    def make_apk(self, directory: Path, name: str, payload: bytes, native: bool = True) -> Path:
        path = directory / name
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("assets/payload.bin", payload)
            if native:
                archive.writestr("lib/x86_64/libn0.so", b"synthetic-native-fixture")
        return path

    def run_audit(self, apk: Path, *extra: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), str(apk), *extra],
            check=False,
            capture_output=True,
            text=True,
        )

    def test_accepts_clean_apk_with_native_library(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            apk = self.make_apk(Path(temp), "clean.apk", b"harmless")
            result = self.run_audit(apk)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertIn("APK audit: PASS", result.stdout)

    def test_rejects_plaintext_even_across_stream_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            padding = b"x" * (1024 * 1024 - 7)
            apk = self.make_apk(Path(temp), "leak.apk", padding + CANARY + RSA_PREFIX)
            result = self.run_audit(apk)
            self.assertEqual(1, result.returncode)
            self.assertIn("protected plaintext remains", result.stderr)
            self.assertIn(CANARY.decode(), result.stderr)
            self.assertIn(RSA_PREFIX.decode(), result.stderr)

    def test_rejects_missing_native_library(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            apk = self.make_apk(Path(temp), "missing-native.apk", b"harmless", native=False)
            result = self.run_audit(apk)
            self.assertEqual(1, result.returncode)
            self.assertIn("libn0.so is missing", result.stderr)

    def test_release_mode_rejects_readable_brand(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            apk = self.make_apk(Path(temp), "brand.apk", b"VaultShield")
            result = self.run_audit(apk, "--forbid-brand")
            self.assertEqual(1, result.returncode)
            self.assertIn("VaultShield", result.stderr)

    def test_release_mode_rejects_brand_in_entry_name(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            apk = self.make_apk(Path(temp), "brand-name.apk", b"harmless")
            with zipfile.ZipFile(apk, "a", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("assets/ValueSheild-hint.bin", b"harmless")
            result = self.run_audit(apk, "--forbid-brand")
            self.assertEqual(1, result.returncode)
            self.assertIn("<entry-name>", result.stderr)
            self.assertIn("ValueSheild", result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
