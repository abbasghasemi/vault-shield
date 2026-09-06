package dev.vaultshield.sample;

import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;

public final class AndroidAttestation {

    private final String alias;
    private final KeyStore keyStore;

    public AndroidAttestation() {
        this("Android Keystore Key");
    }

    public AndroidAttestation(String alias) {
        this.alias = alias;

        try {
            keyStore = KeyStore.getInstance("AndroidKeyStore");
            keyStore.load(null);
        } catch (Exception e) {
            throw new IllegalStateException(
                    "Unable to initialize AndroidKeyStore", e
            );
        }
    }

    public static final class AttestationKey {

        private final String alias;
        private final byte[] challengeNonce;
        private final byte[] keyNonce;
        private final byte[] attestationChallenge;
        private final byte[] publicKeyDer;
        private final List<byte[]> certificateChainDer;
        private final List<String> certificateChainBase64;

        public AttestationKey(
                String alias,
                byte[] challengeNonce,
                byte[] keyNonce,
                byte[] attestationChallenge,
                byte[] publicKeyDer,
                List<byte[]> certificateChainDer,
                List<String> certificateChainBase64
        ) {
            this.alias = alias;
            this.challengeNonce = challengeNonce.clone();
            this.keyNonce = keyNonce.clone();
            this.attestationChallenge = attestationChallenge.clone();
            this.publicKeyDer = publicKeyDer.clone();
            this.certificateChainDer = certificateChainDer;
            this.certificateChainBase64 = certificateChainBase64;
        }

        public String getAlias() {
            return alias;
        }

        public byte[] getChallengeNonce() {
            return challengeNonce.clone();
        }

        public byte[] getKeyNonce() {
            return keyNonce.clone();
        }

        public byte[] getAttestationChallenge() {
            return attestationChallenge.clone();
        }

        public byte[] getPublicKeyDer() {
            return publicKeyDer.clone();
        }

        public List<byte[]> getCertificateChainDer() {
            return certificateChainDer;
        }

        public List<String> getCertificateChainBase64() {
            return certificateChainBase64;
        }
    }

    /**
     * challengeNonce:
     * Nonce صادرشده توسط server برای جلوگیری از replay.
     * <p>
     * keyNonce:
     * Nonce اختصاصی این کلید که باید توسط server ذخیره و به همین key
     * bind شود.
     * <p>
     * هر دو در attestationChallenge قرار می‌گیرند.
     */
    public AttestationKey generateAttestedKey(
            byte[] challengeNonce,
            byte[] keyNonce
    ) {

        validateNonce(challengeNonce, "challengeNonce");
        validateNonce(keyNonce, "keyNonce");

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            throw new UnsupportedOperationException(
                    "Android 9+ is required for strict StrongBox attestation"
            );
        }

        deleteKeyIfExists();

        byte[] attestationChallenge =
                buildAttestationChallenge(
                        challengeNonce,
                        keyNonce
                );

        try {
            KeyPairGenerator keyPairGenerator =
                    KeyPairGenerator.getInstance(
                            KeyProperties.KEY_ALGORITHM_EC,
                            "AndroidKeyStore"
                    );

            KeyGenParameterSpec.Builder builder =
                    new KeyGenParameterSpec.Builder(
                            alias,
                            KeyProperties.PURPOSE_SIGN
                    )
                            .setAlgorithmParameterSpec(
                                    new ECGenParameterSpec("secp256r1")
                            )
                            .setDigests(
                                    KeyProperties.DIGEST_SHA256
                            )
                            .setAttestationChallenge(
                                    attestationChallenge
                            )
                            .setIsStrongBoxBacked(false)
                            .setUserAuthenticationRequired(false)
                            .setInvalidatedByBiometricEnrollment(true);

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(
                        60,
                        KeyProperties.AUTH_BIOMETRIC_STRONG
                                | KeyProperties.AUTH_DEVICE_CREDENTIAL
                );
            } else {
                builder.setUserAuthenticationValidityDurationSeconds(60);
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                builder.setDevicePropertiesAttestationIncluded(true);
            }

            keyPairGenerator.initialize(builder.build());
            keyPairGenerator.generateKeyPair();

            List<X509Certificate> chain =
                    getCertificateChain();

            if (chain.isEmpty()) {
                throw new IllegalStateException(
                        "Empty attestation certificate chain"
                );
            }

            List<byte[]> chainDer = new ArrayList<>();
            List<String> chainBase64 = new ArrayList<>();

            for (X509Certificate certificate : chain) {
                byte[] encoded = certificate.getEncoded();

                chainDer.add(encoded);

                chainBase64.add(
                        Base64.getEncoder()
                                .encodeToString(encoded)
                );
            }

            X509Certificate leaf = chain.get(0);

            return new AttestationKey(
                    alias,
                    challengeNonce,
                    keyNonce,
                    attestationChallenge,
                    leaf.getPublicKey().getEncoded(),
                    Collections.unmodifiableList(chainDer),
                    Collections.unmodifiableList(chainBase64)
            );

        } catch (Exception e) {
            throw new IllegalStateException(
                    "Failed to generate StrongBox attested key",
                    e
            );
        }
    }

    /**
     * ساخت یک representation قطعی برای attestationChallenge.
     * <p>
     * Format:
     * <p>
     * MAGIC(4)
     * VERSION(1)
     * CHALLENGE_NONCE_LENGTH(2)
     * CHALLENGE_NONCE
     * KEY_NONCE_LENGTH(2)
     * KEY_NONCE
     */
    private byte[] buildAttestationChallenge(
            byte[] challengeNonce,
            byte[] keyNonce
    ) {

        try {
            ByteArrayOutputStream out =
                    new ByteArrayOutputStream();

            // MAGIC
            out.write(new byte[]{
                    0x4B, 0x41, 0x54, 0x31
            }); // "KAT1"

            // VERSION
            out.write(0x01);

            // challengeNonce length
            out.write(
                    ByteBuffer.allocate(2)
                            .putShort((short) challengeNonce.length)
                            .array()
            );

            // challengeNonce
            out.write(challengeNonce);

            // keyNonce length
            out.write(
                    ByteBuffer.allocate(2)
                            .putShort((short) keyNonce.length)
                            .array()
            );

            // keyNonce
            out.write(keyNonce);

            return out.toByteArray();

        } catch (Exception e) {
            throw new IllegalStateException(
                    "Unable to construct attestation challenge",
                    e
            );
        }
    }

    private void validateNonce(
            byte[] nonce,
            String name
    ) {
        if (nonce == null || nonce.length == 0) {
            throw new IllegalArgumentException(
                    name + " must not be empty"
            );
        }

        if (nonce.length < 16) {
            throw new IllegalArgumentException(
                    name + " must be at least 16 bytes"
            );
        }

        if (nonce.length > 64) {
            throw new IllegalArgumentException(
                    name + " must not exceed 64 bytes"
            );
        }
    }

    public List<X509Certificate> getCertificateChain() {
        try {
            java.security.cert.Certificate[] chain =
                    keyStore.getCertificateChain(alias);

            if (chain == null || chain.length == 0) {
                throw new IllegalStateException(
                        "No certificate chain found"
                );
            }

            List<X509Certificate> result =
                    new ArrayList<>();

            for (java.security.cert.Certificate certificate : chain) {
                if (!(certificate instanceof X509Certificate)) {
                    throw new IllegalStateException(
                            "Unexpected certificate type"
                    );
                }

                result.add(
                        (X509Certificate) certificate
                );
            }

            return Collections.unmodifiableList(result);

        } catch (Exception e) {
            throw new IllegalStateException(
                    "Unable to read certificate chain",
                    e
            );
        }
    }

    public List<String> getCertificateChainPem() {
        try {
            List<X509Certificate> chain = getCertificateChain();

            List<String> pemChain = new ArrayList<>();

            for (X509Certificate certificate : chain) {
                String base64 = Base64.getMimeEncoder(
                        64,
                        "\n".getBytes(StandardCharsets.US_ASCII)
                ).encodeToString(certificate.getEncoded());

                String pem =
                        "-----BEGIN CERTIFICATE-----\n"
                                + base64
                                + "\n-----END CERTIFICATE-----";

                pemChain.add(pem);
            }

            return Collections.unmodifiableList(pemChain);

        } catch (Exception e) {
            throw new IllegalStateException(
                    "Unable to convert certificate chain to PEM",
                    e
            );
        }
    }

    public PrivateKey getPrivateKey() {
        try {
            KeyStore.Entry entry =
                    keyStore.getEntry(alias, null);

            if (!(entry instanceof KeyStore.PrivateKeyEntry)) {
                throw new IllegalStateException(
                        "Keystore entry is not a private key"
                );
            }

            return ((KeyStore.PrivateKeyEntry) entry)
                    .getPrivateKey();

        } catch (Exception e) {
            throw new IllegalStateException(
                    "Unable to access private key",
                    e
            );
        }
    }

    public byte[] sign(byte[] payload) {
        if (payload == null || payload.length == 0) {
            throw new IllegalArgumentException(
                    "payload must not be empty"
            );
        }

        try {
            Signature signature =
                    Signature.getInstance(
                            "SHA256withECDSA"
                    );

            signature.initSign(
                    getPrivateKey()
            );

            signature.update(payload);

            return signature.sign();

        } catch (Exception e) {
            throw new IllegalStateException(
                    "Unable to sign payload",
                    e
            );
        }
    }

    public void deleteKeyIfExists() {
        try {
            if (keyStore.containsAlias(alias)) {
                keyStore.deleteEntry(alias);
            }
        } catch (Exception e) {
            throw new IllegalStateException(
                    "Unable to delete key",
                    e
            );
        }
    }
}