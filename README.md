# VaultShield 1.1.0

[فارسی](README.fa.md)

VaultShield is an Android library and Gradle plugin that raises the cost of
statically extracting selected strings, numeric constants, byte arrays.
During the build, marked literals are removed from the provider bytecode and
replaced with encrypted payloads. At runtime, native code decrypts a value only
for an APK signed with the expected certificate.

> **Security boundary:** Public keys are not secrets. A client cannot permanently
> hide a value from an attacker who controls the device and can observe runtime
> behavior. VaultShield i[README.md](README.md)s defense in depth against static extraction,
> repackaging, and superficial hooks; it does not guarantee that a runtime value
> is impossible to recover.

## Usage

### Upgrading from 1.0.0

Set both the `dev.vaultshield` plugin and `dev.vaultshield:vault-runtime` to
`1.1.0` and rebuild. Keep your existing `vault.nativeSeed`, `vault.buildSalt`
and `vault.signerSha256` for the same signing certificate. The plugin reads
the application ID from the Android variant automatically.

### Java

Use an argument-free provider containing exactly one supported literal:

```java
@VaultShield(id = "sample-string")
public static String protectedString() {
    return "Hello world";
}

@VaultShield(id = "sample-byte-array")
public static byte[] protectedByteArray() {
    return new byte[] {0x00, 0x2a, -1, Byte.MIN_VALUE, Byte.MAX_VALUE};
}

@VaultShield(id = "sample-byte")
public static byte protectedByte() {
    return -91;
}

@VaultShield(id = "sample-short")
public static short protectedShort() {
    return -23145;
}

@VaultShield(id = "sample-int")
public static int protectedInt() {
    return 0x6a39c52d;
}

@VaultShield(id = "sample-long")
public static long protectedLong() {
    return -72623859790382856L;
}

@VaultShield(id = "sample-float")
public static float protectedFloat() {
    return -73.625f;
}

@VaultShield(id = "sample-double")
public static double protectedDouble() {
    return 918273.6455463728d;
}
```

Initialize VaultShield on a worker thread. Wait for successful completion
before calling any protected provider. The sample starts this work in
`VaultApp.onCreate()` and waits asynchronously in `MainActivity`.

```java
VaultShield.initialize(this, SecurityPolicy.REPORT_ONLY);
```

Initialization reads the base APK and every installed split, verifies the
signature and recomputes the signed content digest for each file. The verified
certificate must match Android's current signer. Both policies enforce these
checks. A failed initialization revokes access. Once selected, `FAIL_CLOSED`
also enforces runtime signal checks for the rest of the process.

Use one current signer and APK Signature Scheme v2, v3 or v3.1 as applicable
to the device. V1-only and hybrid v3.2 installations are unsupported. Pin the
certificate actually delivered to each device group when rotating keys.
Upgrade the plugin and runtime together. Newly built providers bind their keys
to the verified certificate and the variant's `applicationId`. The updated
runtime also reads earlier certificate-bound providers.

### Kotlin

For a Kotlin property, annotate the getter and keep the provider argument-free:

```kotlin
object ProtectedValues {
    @get:VaultShield(id = "sample-string")
    val protectedString: String
        get() = "Hello world"

    @get:VaultShield(id = "timeout-ms")
    val protectedLong: Long
        get() = 12_500L
}
```

Do not use `const val`. The compiler may inline its value at call sites before
the transform runs.

## Provider contract

Every provider must be argument-free and contain exactly one supported
compile-time literal. A contract violation fails the build; VaultShield does
not fall back to an unprotected value.

| Annotation target | Allowed output | Constraint |
| --- | --- | --- |
| `@VaultShield` | `String` | One string literal; at most 8192 UTF-8 bytes |
| `@VaultShield` | `byte[]` | One `new byte[]` or `byteArrayOf` literal; at most 8192 bytes |
| `@VaultShield` | `byte`, `short`, `int`, `long`, `float`, `double` | Exactly one numeric literal |

The following are intentionally rejected:

- Interpolation or runtime calculations.
- Arrays built from fields or method calls.
- Branches that can produce multiple values.
- `boolean` and `char` providers.

## The `id` field

`id` is not a runtime name and is not a secret. It is used only during the
build for domain separation of the derived share, nonce, and cryptographic
identifier. The annotation and `id` are removed from the transformed bytecode.

Choose a stable, preferably unique `id` for each protected concept. Changing it
also changes the generated payload.

## Release preparation

1. Obtain the SHA-256 digest of the certificate that signs the final app. With
   Google Play App Signing, use the **App signing key** certificate, not the
   upload key:

   ```bash
   $ANDROID_HOME/build-tools/36.0.0/apksigner verify \
     --print-certs app-release.apk
   ```

2. Generate the release properties:

   ```bash
   python3 tools/generate_release_properties.py \
     --signer-sha256 YOUR_64_HEX_CERT_DIGEST
   ```

3. Put the generated values in `~/.gradle/gradle.properties` or your CI secret
   store. Never commit them:

   ```properties
   vault.nativeSeed=<64 hex characters>
   vault.buildSalt=<64 hex characters>
   vault.signerSha256=<64 hex characters>
   ```

4. Build the minified Release variant:

   ```bash
   ./gradlew :app:assembleRelease
   ```

`vault.buildSalt` is not embedded in the APK. The native AAR contains no fixed
seed or signer; provider-specific capsules are generated in the consuming app's
bytecode, and native code opens them only for the matching provider. This is an
obfuscation and integrity layer, not a way to store an absolute secret in a
client application.

## Audit the final APK

Add real sensitive literals to `forbidden-release-strings.txt`, one per line,
then audit the actual post-R8 Release artifact:

```bash
python3 tools/audit_apk.py \
  app/build/outputs/apk/release/app-release.apk \
  --forbidden-file forbidden-release-strings.txt \
  --forbid-brand
```

The audit fails when it finds a forbidden literal, a known readable form of
`VaultShield`/`ValueShield`, or a missing `libn0.so`. With `--forbid-brand`,
branded Release text is also checked. Run this audit in CI against the real
Release APK after R8, not against an intermediate build.

## Host self-tests

Run the independent cryptography, Java/C++ compatibility, C++ JNI, and APK
audit checks with:

```bash
./tools/run-host-selftests.sh
```
