package dev.vaultshield.plugin;

import dev.vaultshield.annotation.VaultShield;

final class InvalidTransformFixture {
    @VaultShield
    static boolean wrongReturnType() {
        return true;
    }
}
