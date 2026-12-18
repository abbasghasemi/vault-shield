#!/usr/bin/env python3
"""Source-level checks for JNI/R8 signatures and release text separation."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def require(fragment: str, text: str, location: str) -> None:
    if fragment not in text:
        raise AssertionError(f"Missing contract fragment in {location}: {fragment}")


def verify_java_package_paths(source_root: Path) -> None:
    for path in source_root.rglob("*.java"):
        text = path.read_text("utf-8")
        match = re.search(r"^\s*package\s+([A-Za-z_][\w.]*)\s*;", text, re.MULTILINE)
        if match is None:
            raise AssertionError(f"Missing package declaration: {path}")
        expected = source_root.joinpath(*match.group(1).split("."), path.name)
        if path != expected:
            raise AssertionError(
                f"Package/path mismatch: {path.relative_to(ROOT)} should be "
                f"{expected.relative_to(ROOT)}"
            )


def verify_release_contract() -> None:
    version = (ROOT / "VERSION").read_text("utf-8").strip()
    readme = (ROOT / "README.md").read_text("utf-8")
    changelog = (ROOT / "CHANGELOG.md").read_text("utf-8")
    validation = (ROOT / "VALIDATION.md").read_text("utf-8")
    app_build = (ROOT / "app/build.gradle.kts").read_text("utf-8")
    plugin_build = (ROOT / "shield-plugin/build.gradle.kts").read_text("utf-8")
    runtime_build = (ROOT / "vault-runtime/build.gradle.kts").read_text("utf-8")
    publishing_doc = (ROOT / "PUBLISHING.md").read_text("utf-8")
    publish_script = ROOT / "tools/publish-maven-local.sh"
    publish_script_text = publish_script.read_text("utf-8")
    root_build = (ROOT / "build.gradle.kts").read_text("utf-8")
    gradle_properties = (ROOT / "gradle.properties").read_text("utf-8")

    require(f"# VaultShield {version}", readme, "README.md")
    require(f"## {version}", changelog, "CHANGELOG.md")
    require(f"نسخهٔ {version}", validation, "VALIDATION.md")
    shared_version = 'version = providers.fileContents(layout.projectDirectory.file("../VERSION")).asText.get().trim()'
    require(shared_version, plugin_build, "shield-plugin/build.gradle.kts")
    require(shared_version, runtime_build, "vault-runtime/build.gradle.kts")
    android_plugin_versions = re.findall(
        r'id\("com\.android\.(?:application|library)"\) version "([^"]+)"',
        root_build,
    )
    if len(android_plugin_versions) != 2 or len(set(android_plugin_versions)) != 1:
        raise AssertionError(
            f"Android Gradle Plugin versions are not unified: {android_plugin_versions}"
        )
    require(
        f'com.android.tools.build:gradle-api:{android_plugin_versions[0]}',
        plugin_build,
        "shield-plugin/build.gradle.kts",
    )
    require("`maven-publish`", plugin_build, "shield-plugin/build.gradle.kts")
    require("mavenLocal()", plugin_build, "shield-plugin/build.gradle.kts")
    require('id("maven-publish")', runtime_build, "vault-runtime/build.gradle.kts")
    require('singleVariant("release")', runtime_build, "vault-runtime/build.gradle.kts")
    require('artifactId = "vault-runtime"', runtime_build, "vault-runtime/build.gradle.kts")
    require("mavenLocal()", runtime_build, "vault-runtime/build.gradle.kts")
    require("publishToMavenLocal", publish_script_text, "publish-maven-local.sh")
    require("run-asm-host-selftest.sh", (ROOT / "tools/run-host-selftests.sh").read_text("utf-8"), "run-host-selftests.sh")
    require(f"dev.vaultshield:vault-runtime:{version}", publishing_doc, "PUBLISHING.md")
    require(f"dev.vaultshield:dev.vaultshield.gradle.plugin:{version}", publishing_doc, "PUBLISHING.md")
    if (ROOT / "buildSrc").exists():
        raise AssertionError("Publication-only buildSrc verifier must be removed")
    for removed in (
        ROOT / "shield-plugin/src/main/java/dev/vaultshield/plugin/VaultConstants.java",
        ROOT / "vault-runtime/src/main/cpp/cmake/GenerateVaultConfig.cmake",
        ROOT / "tools/host-include/vault_build_config.h",
    ):
        if removed.exists():
            raise AssertionError(f"Legacy baked-config file remains: {removed.relative_to(ROOT)}")
    for forbidden_setting in ("storePassword", "keyPassword", "C:\\\\Users\\\\"):
        if forbidden_setting in app_build:
            raise AssertionError(
                f"Local signing configuration remains in app/build.gradle.kts: "
                f"{forbidden_setting}"
            )
    if re.search(
        r"^vault\.(?:nativeSeed|buildSalt|signerSha256)\s*=\s*\S+",
        gradle_properties,
        re.MULTILINE,
    ):
        raise AssertionError("Release cryptographic material remains in gradle.properties")

    # Publishing the generic AAR must never read or inject consumer material.
    runtime_cpp = "\n".join(
        path.read_text("utf-8")
        for path in (ROOT / "vault-runtime/src/main/cpp").rglob("*.cpp")
    )
    for forbidden in (
        "VAULT_NATIVE_SEED",
        "VAULT_SIGNER_SHA256",
        "vault_build_config",
        "VerifyVaultPublicationPropertiesTask",
        "DEMO_NATIVE_SEED",
        "DEMO_BUILD_SALT",
        ".orElse(",
    ):
        cmake_text = (ROOT / "vault-runtime/src/main/cpp/CMakeLists.txt").read_text("utf-8")
        if forbidden in runtime_build or forbidden in cmake_text or forbidden in runtime_cpp:
            raise AssertionError(f"Runtime publication still contains a default/baked value: {forbidden}")
    require('nativeSeedHex.set(providers.gradleProperty("vault.nativeSeed"))', app_build, "app/build.gradle.kts")
    require('buildSaltHex.set(providers.gradleProperty("vault.buildSalt"))', app_build, "app/build.gradle.kts")
    require('signerSha256Hex.set(providers.gradleProperty("vault.signerSha256"))', app_build, "app/build.gradle.kts")
    if ".orElse(" in (ROOT / "shield-plugin/src/main/java/dev/vaultshield/plugin/VaultShieldPlugin.java").read_text("utf-8"):
        raise AssertionError("Consumer crypto properties must not have defaults")


def verify_runtime_contract() -> None:
    bridge = (ROOT / "vault-runtime/src/main/java/q0/n.java").read_text("utf-8")
    runtime = (
        ROOT / "vault-runtime/src/main/java/dev/vaultshield/runtime/VaultRuntime.java"
    ).read_text("utf-8")
    native = (ROOT / "vault-runtime/src/main/cpp/vault_jni.cpp").read_text("utf-8")
    rules = (ROOT / "vault-runtime/consumer-rules.pro").read_text("utf-8")
    cmake = (ROOT / "vault-runtime/src/main/cpp/CMakeLists.txt").read_text("utf-8")
    visitor = (
        ROOT / "shield-plugin/src/main/java/dev/vaultshield/plugin/VaultClassVisitor.java"
    ).read_text("utf-8")

    runtime_annotations = ROOT / "vault-runtime/src/main/java/dev/vaultshield/annotation"
    annotation_files = sorted(path.name for path in runtime_annotations.glob("*.java"))
    if annotation_files != ["VaultShield.java"]:
        raise AssertionError(
            f"Expected exactly VaultShield.java in {runtime_annotations}: {annotation_files}"
        )
    annotation_definitions = []
    for path in ROOT.rglob("*.java"):
        if "public @interface" in path.read_text("utf-8"):
            annotation_definitions.append(path.relative_to(ROOT))
    if annotation_definitions != [
        Path("vault-runtime/src/main/java/dev/vaultshield/annotation/VaultShield.java")
    ]:
        raise AssertionError(
            f"Expected one annotation definition in the project: {annotation_definitions}"
        )
    annotation = (runtime_annotations / "VaultShield.java").read_text("utf-8")
    require("public @interface VaultShield", annotation, "VaultShield.java")
    require(
        '"Ldev/vaultshield/annotation/VaultShield;"',
        visitor,
        "VaultClassVisitor.java",
    )
    require(
        'BYTE_ARRAY("()[B", "revealBytes", "([B[B[B[B[B)[B")',
        visitor,
        "VaultClassVisitor.java",
    )

    contracts = (
        (
            "a",
            "public static native byte[] a(\n            byte[] p, byte[] s, byte[] i, byte[] k, byte[] e);",
            "([B[B[B[B[B)[B",
            "public static native byte[] a(byte[], byte[], byte[], byte[], byte[]);",
        ),
        ("b", "public static native int b();", "()I",
         "public static native int b();"),
        (
            "c",
            "public static native byte c(\n            byte[] p, byte[] s, byte[] i, byte[] k, byte[] e);",
            "([B[B[B[B[B)B",
            "public static native byte c(byte[], byte[], byte[], byte[], byte[]);",
        ),
        (
            "d",
            "public static native short d(\n            byte[] p, byte[] s, byte[] i, byte[] k, byte[] e);",
            "([B[B[B[B[B)S",
            "public static native short d(byte[], byte[], byte[], byte[], byte[]);",
        ),
        (
            "e",
            "public static native int e(\n            byte[] p, byte[] s, byte[] i, byte[] k, byte[] e);",
            "([B[B[B[B[B)I",
            "public static native int e(byte[], byte[], byte[], byte[], byte[]);",
        ),
        (
            "f",
            "public static native long f(\n            byte[] p, byte[] s, byte[] i, byte[] k, byte[] e);",
            "([B[B[B[B[B)J",
            "public static native long f(byte[], byte[], byte[], byte[], byte[]);",
        ),
        (
            "g",
            "public static native float g(\n            byte[] p, byte[] s, byte[] i, byte[] k, byte[] e);",
            "([B[B[B[B[B)F",
            "public static native float g(byte[], byte[], byte[], byte[], byte[]);",
        ),
        (
            "h",
            "public static native double h(\n            byte[] p, byte[] s, byte[] i, byte[] k, byte[] e);",
            "([B[B[B[B[B)D",
            "public static native double h(byte[], byte[], byte[], byte[], byte[]);",
        ),
    )
    for method, java_fragment, descriptor, rule_fragment in contracts:
        require(java_fragment, bridge, "q0/n.java")
        require(
            f'const_cast<char*>("{method}"), const_cast<char*>("{descriptor}")',
            native,
            "vault_jni.cpp",
        )
        require(rule_fragment, rules, "consumer-rules.pro")
        require(f"n.{method}(", runtime, "VaultRuntime.java")

    require(
        "public static byte[] revealBytes(\n            byte[] payload,\n            byte[] share,\n            byte[] idHash,\n            byte[] seedCapsule,\n            byte[] signerCapsule)",
        runtime,
        "VaultRuntime.java",
    )

    require('NativeLoader.proxyHandler().loadLibrary("n0")', bridge, "q0/n.java")
    require("private static final Class<?> STATE_OWNER = VaultShield.class", bridge, "q0/n.java")
    require("private static final java.lang.Class STATE_OWNER;", rules, "consumer-rules.pro")
    require("private static byte[] readySigner(byte[]);", rules, "consumer-rules.pro")
    require('GetStaticMethodID(owner, "readySigner", "([B)[B")', native, "vault_jni.cpp")
    require("add_library(n0 SHARED", cmake, "CMakeLists.txt")
    require('env->FindClass("q0/n")', native, "vault_jni.cpp")


def main() -> int:
    verify_runtime_contract()
    verify_release_contract()

    forbidden = (b"VaultShield", b"ValueShield", b"ValueSheild")
    release_files = list((ROOT / "app/src/release").rglob("*"))
    release_files.extend((ROOT / "app/src/main/res").rglob("*"))
    release_files.append(ROOT / "app/src/main/AndroidManifest.xml")
    for path in release_files:
        if path.is_file():
            data = path.read_bytes()
            for brand in forbidden:
                if brand in data:
                    raise AssertionError(f"Release text leak in {path}: {brand!r}")

    main_activity = (
        ROOT / "app/src/main/java/dev/vaultshield/sample/MainActivity.java"
    ).read_bytes()
    for brand in forbidden:
        if brand in main_activity:
            raise AssertionError(f"Shared activity contains debug brand: {brand!r}")
    require(
        "VaultShield active",
        (
            ROOT / "app/src/debug/java/dev/vaultshield/sample/DisplayText.java"
        ).read_text("utf-8"),
        "debug DisplayText.java",
    )

    source_roots = (
        ROOT / "app/src/main/java",
        ROOT / "app/src/debug/java",
        ROOT / "app/src/release/java",
        ROOT / "vault-runtime/src/main/java",
        ROOT / "shield-plugin/src/main/java",
        ROOT / "shield-plugin/src/test/java",
        ROOT / "tools/selftest-java",
    )
    for source_root in source_roots:
        verify_java_package_paths(source_root)

    print("Source contract self-test: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
