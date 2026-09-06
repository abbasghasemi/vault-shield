package dev.vaultshield.plugin;

import dev.vaultshield.annotation.VaultShield;

final class MultipleLiteralTransformFixture {
    @VaultShield
    static String multipleValues() {
        return System.nanoTime() == 0 ? "first-value" : "second-value";
    }
}
