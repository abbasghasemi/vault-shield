package dev.vaultshield.runtime;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

final class AppIdentity {
    private AppIdentity() {}

    // Must match the plugin's v2 encoding. The signer is a fixed-width SHA-256 digest.
    static byte[] derive(byte[] signer, String applicationId) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update("app-v2".getBytes(StandardCharsets.US_ASCII));
            digest.update(signer);
            return digest.digest(applicationId.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new SecurityException("E05", e);
        }
    }
}
