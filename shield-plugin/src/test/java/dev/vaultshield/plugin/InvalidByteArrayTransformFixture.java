package dev.vaultshield.plugin;

import java.nio.charset.StandardCharsets;

import dev.vaultshield.annotation.VaultShield;

final class InvalidByteArrayTransformFixture {
    @VaultShield
    static byte[] computedValue() {
        return "not-a-literal-array".getBytes(StandardCharsets.UTF_8);
    }
}
