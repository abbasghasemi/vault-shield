#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$project_dir"
version="$(tr -d '[:space:]' < VERSION)"

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
  cat <<'USAGE'
Usage: ./tools/publish-maven-local.sh [Gradle arguments]

Publishes the VaultShield Gradle plugin and the application-agnostic runtime
to Maven Local. Publication does not read vault.nativeSeed, vault.buildSalt,
or vault.signerSha256. The consuming application must provide all three when
the plugin transforms its own classes.
USAGE
  exit 0
fi

./gradlew -p shield-plugin publishToMavenLocal "$@"
./gradlew :vault-runtime:publishToMavenLocal "$@"

echo "Published dev.vaultshield:dev.vaultshield.gradle.plugin:${version} and"
echo "dev.vaultshield:vault-runtime:${version} to Maven Local."
