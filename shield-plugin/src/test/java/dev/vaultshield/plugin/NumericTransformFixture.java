package dev.vaultshield.plugin;

import dev.vaultshield.annotation.VaultShield;

final class NumericTransformFixture {
    @VaultShield(id = "byte-id-visible-only-at-build")
    static byte byteValue() { return -91; }

    @VaultShield(id = "short-id-visible-only-at-build")
    static short shortValue() { return -23145; }

    @VaultShield(id = "int-id-visible-only-at-build")
    static int intValue() { return 1782170925; }

    @VaultShield(id = "long-id-visible-only-at-build")
    static long longValue() { return -72623859790382856L; }

    @VaultShield(id = "float-id-visible-only-at-build")
    static float floatValue() { return -73.625f; }

    @VaultShield(id = "double-id-visible-only-at-build")
    static double doubleValue() { return 918273.6455463728d; }
}
