package dev.vaultshield.plugin;

import dev.vaultshield.annotation.VaultShield;

final class AnnotatedFixture {
    @VaultShield(id = "fixture-readable-id")
    static String protectedValue() {
        return "BYTECODE_PLAINTEXT_MUST_DISAPPEAR_42";
    }

    @VaultShield(id = "numeric-byte-id")
    static byte byteValue() { return -91; }

    @VaultShield(id = "numeric-short-id")
    static short shortValue() { return -23145; }

    @VaultShield(id = "numeric-int-id")
    static int intValue() { return 1782170925; }

    @VaultShield(id = "numeric-long-id")
    static long longValue() { return -72623859790382856L; }

    @VaultShield(id = "numeric-float-id")
    static float floatValue() { return -73.625f; }

    @VaultShield(id = "numeric-double-id")
    static double doubleValue() { return 918273.6455463728d; }

    @VaultShield(id = "byte-array-id")
    static byte[] byteArrayValue() { return new byte[] {0, 1, -1, -128, 127, 42}; }

    @VaultShield(id = "empty-byte-array-id")
    static byte[] emptyByteArrayValue() { return new byte[0]; }
}
