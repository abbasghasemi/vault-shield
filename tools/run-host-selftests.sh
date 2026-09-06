#!/usr/bin/env sh
set -eu

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work_dir="$project_dir/build/host-selftest"
mkdir -p "$work_dir/java"

if command -v javac >/dev/null 2>&1; then
  java_compiler="javac"
else
  java_compiler="java com.sun.tools.javac.Main"
fi

# shellcheck disable=SC2086
$java_compiler -d "$work_dir/java" \
  "$project_dir/shield-plugin/src/main/java/dev/vaultshield/plugin/CryptoConfig.java" \
  "$project_dir/shield-plugin/src/main/java/dev/vaultshield/plugin/CryptoEngine.java" \
  "$project_dir/tools/selftest-java/dev/vaultshield/plugin/CryptoSelfTest.java"

java -cp "$work_dir/java" dev.vaultshield.plugin.CryptoSelfTest

bash "$project_dir/tools/run-asm-host-selftest.sh"

c++ -std=c++17 -O2 -Wall -Wextra -Werror \
  -I"$project_dir/vault-runtime/src/main/cpp" \
  "$project_dir/vault-runtime/src/main/cpp/vault_crypto.cpp" \
  "$project_dir/tools/native-selftest.cpp" \
  -o "$work_dir/native-selftest"

"$work_dir/native-selftest"

python3 "$project_dir/tools/test_audit.py"
python3 "$project_dir/tools/test_contract.py"

java_bin=$(command -v java)
java_home_dir=$(dirname "$(dirname "$(readlink -f "$java_bin")")")
if [ -f "$java_home_dir/include/jni.h" ] && [ "$(uname -s)" = "Linux" ]; then
  jni_includes="-I$java_home_dir/include -I$java_home_dir/include/linux"
  jni_source="JDK"
else
  jni_includes="-I$project_dir/tools/jni-stub"
  jni_source="offline stub"
fi

# shellcheck disable=SC2086
c++ -std=c++17 -O2 -fPIC -fvisibility=hidden -fno-exceptions -fno-rtti \
  -Wall -Wextra -Werror \
  $jni_includes \
  -I"$project_dir/vault-runtime/src/main/cpp" \
  "$project_dir/vault-runtime/src/main/cpp/vault_crypto.cpp" \
  "$project_dir/vault-runtime/src/main/cpp/vault_jni.cpp" \
  -shared -o "$work_dir/libn0-host.so"
echo "JNI host syntax self-test: PASS ($jni_source headers)"
