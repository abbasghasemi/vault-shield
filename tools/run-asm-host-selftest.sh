#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
test_dir="$(mktemp -d)"
trap 'rm -rf -- "$test_dir"' EXIT

plugin_src="$test_dir/src/dev/vaultshield/plugin"
annotation_src="$test_dir/src/dev/vaultshield/annotation"
classes="$test_dir/classes"
mkdir -p "$plugin_src" "$annotation_src" "$classes"

cp "$project_dir/shield-plugin/src/main/java/dev/vaultshield/plugin/CryptoConfig.java" \
  "$plugin_src/"
cp "$project_dir/shield-plugin/src/main/java/dev/vaultshield/plugin/CryptoEngine.java" \
  "$plugin_src/"
cp "$project_dir/shield-plugin/src/main/java/dev/vaultshield/plugin/VaultClassVisitor.java" \
  "$plugin_src/"
cp "$project_dir/tools/selftest-java/dev/vaultshield/plugin/AnnotatedFixture.java" \
  "$plugin_src/"
cp "$project_dir/tools/selftest-java/dev/vaultshield/plugin/BytecodeTransformSelfTest.java" \
  "$plugin_src/"
cp "$project_dir/vault-runtime/src/main/java/dev/vaultshield/annotation/VaultShield.java" \
  "$annotation_src/"

# JDK 17 bundles ASM for its own class-file work. A temporary import rewrite lets
# this offline test exercise the transformer without changing production sources.
sed -i \
  -e 's/org\.objectweb\.asm/jdk.internal.org.objectweb.asm/g' \
  -e 's/Opcodes\.ASM9/Opcodes.ASM8/g' \
  "$plugin_src/VaultClassVisitor.java" \
  "$plugin_src/BytecodeTransformSelfTest.java"

if command -v javac >/dev/null 2>&1; then
  javac --add-exports java.base/jdk.internal.org.objectweb.asm=ALL-UNNAMED \
    -d "$classes" \
    "$plugin_src/CryptoConfig.java" \
    "$plugin_src/CryptoEngine.java" \
    "$plugin_src/VaultClassVisitor.java" \
    "$plugin_src/AnnotatedFixture.java" \
    "$plugin_src/BytecodeTransformSelfTest.java" \
    "$annotation_src/VaultShield.java"
else
  java com.sun.tools.javac.Main \
    --add-exports java.base/jdk.internal.org.objectweb.asm=ALL-UNNAMED \
    -d "$classes" \
    "$plugin_src/CryptoConfig.java" \
    "$plugin_src/CryptoEngine.java" \
    "$plugin_src/VaultClassVisitor.java" \
    "$plugin_src/AnnotatedFixture.java" \
    "$plugin_src/BytecodeTransformSelfTest.java" \
    "$annotation_src/VaultShield.java"
fi

java --add-exports java.base/jdk.internal.org.objectweb.asm=ALL-UNNAMED \
  -cp "$classes" dev.vaultshield.plugin.BytecodeTransformSelfTest
