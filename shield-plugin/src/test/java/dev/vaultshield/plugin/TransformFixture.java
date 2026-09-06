package dev.vaultshield.plugin;

import dev.vaultshield.annotation.VaultShield;

final class TransformFixture {
    @VaultShield(id = "readable-test-id")
    static String value() {
        return "TRANSFORM_TEST_SECRET_63a4";
    }
}
