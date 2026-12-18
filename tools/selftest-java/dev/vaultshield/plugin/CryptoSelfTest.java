package dev.vaultshield.plugin;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class CryptoSelfTest {
    private static final String TEST_NATIVE_SEED =
            "21c4a33e01c88abc3b3d86be23f95df517c632763767f7cc7efeced4ff71a4aa";
    private static final String TEST_BUILD_SALT =
            "f9a04c7aab5688b2abef70db76ee6c2919d16dde379f6b20c215b118fdd9743d";
    private static final String TEST_SIGNER =
            "4c7be948fd943e2723dd50d0af219cc3d826112aa4fe5933f6e2a5677faf2419";
    private static final String TEST_APP_ID = "dev.vaultshield.sample";

    public static void main(String[] args) {
        testChaChaVector();
        testProtectedPayloadRoundTrip();
        testByteArrayPayloadRoundTrip();
        testEveryConsumerInputAffectsMaterial();
        testRequiredInputs();
        System.out.println("Java crypto self-test: PASS");
    }

    private static void testChaChaVector() {
        byte[] key = sequence(32);
        byte[] nonce = hex("000000090000004a00000000");
        byte[] actual = CryptoEngine.chacha20Xor(key, nonce, 1, new byte[64]);
        byte[] expected = hex(
                "10f1e7e4d13b5915500fdd1fa32071c4"
                        + "c7d1f4c733c068030422aa9ac3d46c4e"
                        + "d2826446079faa0914c2d705d98b02a2"
                        + "b5129cd1de164eb9cbd083e8a2503c4e");
        require(Arrays.equals(expected, actual), "RFC 8439 ChaCha20 vector mismatch");
    }

    private static void testProtectedPayloadRoundTrip() {
        CryptoConfig config = CryptoConfig.create(
                TEST_NATIVE_SEED, TEST_BUILD_SALT, TEST_SIGNER, TEST_APP_ID);
        require(Arrays.equals(config.appIdentity(), hex(
                "c0576f331838d15da42b12b3608d678eae45167ba27cf9c1edbde57a5e94a139")),
                "application identity mismatch");
        CryptoEngine engine = new CryptoEngine(config);
        String value = "RSA pin: سلام / sha256/example";
        String logicalId = "sample/Values#rsa()Ljava/lang/String;#rsa#0";
        CryptoEngine.Material first = engine.protect(value, logicalId);
        CryptoEngine.Material second = engine.protect(value, logicalId);
        require(Arrays.equals(first.payload, second.payload), "build must be reproducible");
        require(!new String(first.payload, StandardCharsets.UTF_8).contains("RSA pin"),
                "payload exposed plaintext");

        byte[] clear = decrypt(config, first);
        require(value.equals(new String(clear, StandardCharsets.UTF_8)), "round-trip mismatch");

        System.out.println("CROSS_PAYLOAD=" + toHex(first.payload));
        System.out.println("CROSS_SHARE=" + toHex(first.share));
        System.out.println("CROSS_ID=" + toHex(first.idHash));
        System.out.println("CROSS_APP_IDENTITY=" + toHex(config.appIdentity()));
        System.out.println("CROSS_SEED_CAPSULE=" + toHex(first.seedCapsule));
        System.out.println("CROSS_SIGNER_CAPSULE=" + toHex(first.signerCapsule));
        System.out.println("CROSS_PLAIN=" + toHex(value.getBytes(StandardCharsets.UTF_8)));
    }

    private static void testByteArrayPayloadRoundTrip() {
        CryptoConfig config = CryptoConfig.create(
                TEST_NATIVE_SEED, TEST_BUILD_SALT, TEST_SIGNER, TEST_APP_ID);
        CryptoEngine engine = new CryptoEngine(config);
        byte[] expected = new byte[] {0, 1, -1, -128, 127, 42};
        byte[] input = expected.clone();
        CryptoEngine.Material material = engine.protectByteArray(input, "bytes#round-trip");
        require(Arrays.equals(input, new byte[input.length]), "byte[] input was not cleared");
        byte[] clear = decrypt(config, material);
        require(Arrays.equals(expected, clear), "byte[] round-trip mismatch");

        byte[] empty = new byte[0];
        CryptoEngine.Material emptyMaterial = engine.protectByteArray(empty, "bytes#empty");
        require(decrypt(config, emptyMaterial).length == 0, "empty byte[] round-trip mismatch");

        byte[] maximum = new byte[CryptoEngine.MAX_LITERAL_BYTES];
        Arrays.fill(maximum, (byte) 0x5a);
        engine.protectByteArray(maximum, "bytes#maximum");
        require(Arrays.equals(maximum, new byte[maximum.length]), "maximum byte[] was not cleared");

        byte[] oversized = new byte[CryptoEngine.MAX_LITERAL_BYTES + 1];
        Arrays.fill(oversized, (byte) 0x5a);
        boolean rejected = false;
        try {
            engine.protectByteArray(oversized, "bytes#oversized");
        } catch (IllegalArgumentException expectedError) {
            rejected = true;
        }
        require(rejected, "oversized byte[] was accepted");
        require(Arrays.equals(oversized, new byte[oversized.length]), "oversized byte[] was not cleared");
    }

    private static byte[] decrypt(CryptoConfig config, CryptoEngine.Material material) {
        byte[] raw = CryptoEngine.applyWireMask(
                material.payload, material.share, material.idHash);
        int prefix = 4 + (material.share[0] & 7);
        int suffix = 3 + (material.share[1] & 7);
        byte[] nonce = Arrays.copyOfRange(raw, prefix, prefix + 12);
        byte[] tag = Arrays.copyOfRange(raw, prefix + 12, prefix + 28);
        byte[] cipher = Arrays.copyOfRange(raw, prefix + 28, raw.length - suffix);
        byte[] seedMask = CryptoEngine.sha256(
                material.share,
                material.idHash,
                "seed-capsule-v1".getBytes(StandardCharsets.US_ASCII));
        byte[] seed = xor(material.seedCapsule, seedMask);
        require(Arrays.equals(config.nativeSeed(), seed), "native seed capsule mismatch");
        byte[] identity = config.appIdentity();
        byte[] commitment = CryptoEngine.sha256(
                "signer-capsule-v2".getBytes(StandardCharsets.US_ASCII),
                material.share, material.idHash, identity);
        require(material.signerCapsule.length == 33 && material.signerCapsule[0] == 2,
                "unexpected signer capsule format");
        require(Arrays.equals(commitment, Arrays.copyOfRange(material.signerCapsule, 1, 33)),
                "signer capsule mismatch");
        byte[] key = CryptoEngine.sha256(seed, material.share, nonce, identity, material.idHash);
        byte[] expectedTag = Arrays.copyOf(
                CryptoEngine.hmacSha256(
                        key, CryptoEngine.concat(
                                nonce, cipher, material.idHash,
                                Arrays.copyOf(raw, prefix),
                                Arrays.copyOfRange(raw, raw.length - suffix, raw.length))), 16);
        require(Arrays.equals(tag, expectedTag), "payload HMAC mismatch");
        return CryptoEngine.chacha20Xor(key, nonce, 1, cipher);
    }

    private static void testRequiredInputs() {
        requireRejected("", TEST_BUILD_SALT, TEST_SIGNER, TEST_APP_ID, "missing native seed");
        requireRejected(TEST_NATIVE_SEED, "", TEST_SIGNER, TEST_APP_ID, "missing build salt");
        requireRejected(TEST_NATIVE_SEED, TEST_BUILD_SALT, "", TEST_APP_ID, "missing signer");
        requireRejected(TEST_NATIVE_SEED, TEST_BUILD_SALT, TEST_SIGNER, " ", "blank app id");
    }

    private static void testEveryConsumerInputAffectsMaterial() {
        String value = "same-value";
        String id = "same-id";
        CryptoEngine.Material baseline = new CryptoEngine(CryptoConfig.create(
                TEST_NATIVE_SEED, TEST_BUILD_SALT, TEST_SIGNER, TEST_APP_ID)).protect(value, id);
        CryptoEngine.Material changedSeed = new CryptoEngine(CryptoConfig.create(
                replaceLast(TEST_NATIVE_SEED, 'e'), TEST_BUILD_SALT, TEST_SIGNER, TEST_APP_ID))
                .protect(value, id);
        CryptoEngine.Material changedSalt = new CryptoEngine(CryptoConfig.create(
                TEST_NATIVE_SEED, replaceLast(TEST_BUILD_SALT, '8'), TEST_SIGNER, TEST_APP_ID))
                .protect(value, id);
        CryptoEngine.Material changedSigner = new CryptoEngine(CryptoConfig.create(
                TEST_NATIVE_SEED, TEST_BUILD_SALT, replaceLast(TEST_SIGNER, '1'), TEST_APP_ID))
                .protect(value, id);
        CryptoEngine.Material changedApp = new CryptoEngine(CryptoConfig.create(
                TEST_NATIVE_SEED, TEST_BUILD_SALT, TEST_SIGNER, TEST_APP_ID + ".other"))
                .protect(value, id);

        require(!Arrays.equals(baseline.payload, changedSeed.payload),
                "native seed did not affect payload");
        require(!Arrays.equals(baseline.payload, changedSalt.payload),
                "build salt did not affect payload");
        require(!Arrays.equals(baseline.payload, changedSigner.payload),
                "signer digest did not affect payload");
        require(!Arrays.equals(baseline.payload, changedApp.payload),
                "application id did not affect payload");
    }

    private static String replaceLast(String value, char replacement) {
        return value.substring(0, value.length() - 1) + replacement;
    }

    private static void requireRejected(
            String seed, String salt, String signer, String applicationId, String message) {
        boolean rejected = false;
        try {
            CryptoConfig.create(seed, salt, signer, applicationId);
        } catch (IllegalArgumentException expected) {
            rejected = true;
        }
        require(rejected, message + " was accepted");
    }

    private static byte[] xor(byte[] left, byte[] right) {
        byte[] result = new byte[left.length];
        for (int i = 0; i < result.length; i++) {
            result[i] = (byte) (left[i] ^ right[i]);
        }
        return result;
    }

    private static byte[] sequence(int length) {
        byte[] result = new byte[length];
        for (int i = 0; i < length; i++) result[i] = (byte) i;
        return result;
    }

    private static byte[] hex(String value) {
        byte[] result = new byte[value.length() / 2];
        for (int i = 0; i < result.length; i++) {
            result[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
        }
        return result;
    }

    private static String toHex(byte[] value) {
        StringBuilder result = new StringBuilder(value.length * 2);
        for (byte b : value) result.append(String.format("%02x", b & 0xff));
        return result.toString();
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
