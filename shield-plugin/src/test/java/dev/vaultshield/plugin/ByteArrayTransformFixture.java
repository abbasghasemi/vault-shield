package dev.vaultshield.plugin;

import dev.vaultshield.annotation.VaultShield;

final class ByteArrayTransformFixture {
    @VaultShield(id = "byte-array-id-visible-only-at-build")
    static byte[] byteArrayValue() {
        return new byte[] {0, 1, -1, -128, 127, 42};
    }

    @VaultShield(id = "empty-byte-array-id-visible-only-at-build")
    static byte[] emptyByteArrayValue() {
        return new byte[0];
    }
}
