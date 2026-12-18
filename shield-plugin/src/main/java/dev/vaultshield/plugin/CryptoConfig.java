package dev.vaultshield.plugin;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

final class CryptoConfig {
    private final byte[] nativeSeed;
    private final byte[] buildSalt;
    private final byte[] appIdentity;

    private CryptoConfig(byte[] nativeSeed, byte[] buildSalt, byte[] appIdentity) {
        this.nativeSeed = nativeSeed;
        this.buildSalt = buildSalt;
        this.appIdentity = appIdentity;
    }

    static CryptoConfig create(
            String nativeSeedHex,
            String buildSaltHex,
            String signerHex,
            String applicationId) {
        if (applicationId == null || applicationId.isBlank()) {
            throw new IllegalArgumentException("The Android variant must specify an applicationId");
        }
        byte[] nativeSeed = parseHex32("vault.nativeSeed", nativeSeedHex);
        byte[] buildSalt = parseHex32("vault.buildSalt", buildSaltHex);
        byte[] signer = parseHex32("vault.signerSha256", signerHex);
        // Must match the runtime's derivation from the installed app and its current signer.
        byte[] identity = CryptoEngine.sha256(
                "app-v2".getBytes(StandardCharsets.US_ASCII),
                signer,
                applicationId.getBytes(StandardCharsets.UTF_8));
        return new CryptoConfig(nativeSeed, buildSalt, identity);
    }

    private static byte[] parseHex32(String name, String value) {
        String normalized = value == null ? "" : value.trim();
        if (!normalized.matches("(?i)[0-9a-f]{64}")) {
            throw new IllegalArgumentException(
                    name + " is required in the consuming app and must contain exactly "
                            + "64 hex characters; VaultShield provides no default value");
        }
        byte[] out = new byte[32];
        for (int i = 0; i < out.length; i++) {
            int p = i * 2;
            out[i] = (byte) Integer.parseInt(normalized.substring(p, p + 2), 16);
        }
        return out;
    }

    byte[] nativeSeed() {
        return Arrays.copyOf(nativeSeed, nativeSeed.length);
    }

    byte[] buildSalt() {
        return Arrays.copyOf(buildSalt, buildSalt.length);
    }

    byte[] appIdentity() {
        return Arrays.copyOf(appIdentity, appIdentity.length);
    }
}
