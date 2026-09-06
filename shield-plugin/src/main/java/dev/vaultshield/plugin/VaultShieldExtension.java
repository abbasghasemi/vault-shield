package dev.vaultshield.plugin;

import org.gradle.api.provider.Property;

/** Public Gradle DSL for VaultShield. */
public abstract class VaultShieldExtension {
    public abstract Property<Boolean> getEnabled();

    /** Required 32-byte hex seed supplied by the consuming application. */
    public abstract Property<String> getNativeSeedHex();

    /** 32-byte hex build salt used only while transforming bytecode. */
    public abstract Property<String> getBuildSaltHex();

    /** Required SHA-256 digest of the certificate that signs this application variant. */
    public abstract Property<String> getSignerSha256Hex();
}
