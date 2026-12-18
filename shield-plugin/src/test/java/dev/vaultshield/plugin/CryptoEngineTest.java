package dev.vaultshield.plugin;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

import java.util.Arrays;

final class CryptoEngineTest {
    @Test
    void matchesRfc8439ChaCha20Block() {
        byte[] key = new byte[32];
        for (int i = 0; i < key.length; i++) key[i] = (byte) i;
        byte[] nonce = hex("000000090000004a00000000");
        byte[] expected = hex(
                "10f1e7e4d13b5915500fdd1fa32071c4"
                        + "c7d1f4c733c068030422aa9ac3d46c4e"
                        + "d2826446079faa0914c2d705d98b02a2"
                        + "b5129cd1de164eb9cbd083e8a2503c4e");
        assertArrayEquals(expected,
                CryptoEngine.chacha20Xor(key, nonce, 1, new byte[64]));
    }

    @Test
    void materialIsDeterministicWithinOneRelease() {
        CryptoConfig config = TestCryptoValues.config();
        CryptoEngine engine = new CryptoEngine(config);
        CryptoEngine.Material first = engine.protect("hello", "owner#method#0");
        CryptoEngine.Material second = engine.protect("hello", "owner#method#0");
        assertArrayEquals(first.payload, second.payload);
        assertArrayEquals(first.share, second.share);
        assertArrayEquals(first.idHash, second.idHash);
        assertArrayEquals(first.seedCapsule, second.seedCapsule);
        assertArrayEquals(first.signerCapsule, second.signerCapsule);
    }

    @Test
    void refusesEveryMissingConfigurationValue() {
        assertThrows(IllegalArgumentException.class, () -> CryptoConfig.create(
                "", TestCryptoValues.BUILD_SALT, TestCryptoValues.SIGNER,
                TestCryptoValues.APPLICATION_ID));
        assertThrows(IllegalArgumentException.class, () -> CryptoConfig.create(
                TestCryptoValues.NATIVE_SEED, "", TestCryptoValues.SIGNER,
                TestCryptoValues.APPLICATION_ID));
        assertThrows(IllegalArgumentException.class, () -> CryptoConfig.create(
                TestCryptoValues.NATIVE_SEED, TestCryptoValues.BUILD_SALT, "",
                TestCryptoValues.APPLICATION_ID));
        for (String invalid : new String[]{null, "", " "}) {
            assertThrows(IllegalArgumentException.class, () -> CryptoConfig.create(
                    TestCryptoValues.NATIVE_SEED, TestCryptoValues.BUILD_SALT,
                    TestCryptoValues.SIGNER, invalid));
        }
    }

    @Test
    void everyConsumerInputAffectsProtectedMaterial() {
        CryptoEngine.Material baseline = new CryptoEngine(TestCryptoValues.config())
                .protect("same-value", "same-id");
        CryptoEngine.Material changedSeed = new CryptoEngine(CryptoConfig.create(
                replaceLast(TestCryptoValues.NATIVE_SEED, 'e'),
                TestCryptoValues.BUILD_SALT,
                TestCryptoValues.SIGNER,
                TestCryptoValues.APPLICATION_ID)).protect("same-value", "same-id");
        CryptoEngine.Material changedSalt = new CryptoEngine(CryptoConfig.create(
                TestCryptoValues.NATIVE_SEED,
                replaceLast(TestCryptoValues.BUILD_SALT, '8'),
                TestCryptoValues.SIGNER,
                TestCryptoValues.APPLICATION_ID)).protect("same-value", "same-id");
        CryptoEngine.Material changedSigner = new CryptoEngine(CryptoConfig.create(
                TestCryptoValues.NATIVE_SEED,
                TestCryptoValues.BUILD_SALT,
                replaceLast(TestCryptoValues.SIGNER, '1'),
                TestCryptoValues.APPLICATION_ID)).protect("same-value", "same-id");
        CryptoEngine.Material changedApp = new CryptoEngine(CryptoConfig.create(
                TestCryptoValues.NATIVE_SEED,
                TestCryptoValues.BUILD_SALT,
                TestCryptoValues.SIGNER,
                TestCryptoValues.APPLICATION_ID + ".other")).protect("same-value", "same-id");

        assertFalse(Arrays.equals(baseline.payload, changedSeed.payload));
        assertFalse(Arrays.equals(baseline.payload, changedSalt.payload));
        assertFalse(Arrays.equals(baseline.payload, changedSigner.payload));
        assertFalse(Arrays.equals(baseline.signerCapsule, changedSigner.signerCapsule));
        assertFalse(Arrays.equals(baseline.payload, changedApp.payload));
        assertFalse(Arrays.equals(baseline.signerCapsule, changedApp.signerCapsule));
    }

    @Test
    void numericMaterialIsDomainSeparatedAndClearsInput() {
        CryptoConfig config = TestCryptoValues.config();
        CryptoEngine engine = new CryptoEngine(config);
        byte[] firstPlain = hex("8877665544332211");
        byte[] samePlain = firstPlain.clone();
        byte[] otherDomainPlain = firstPlain.clone();

        CryptoEngine.Material first = engine.protectBytes(firstPlain, "numeric#one");
        CryptoEngine.Material same = engine.protectBytes(samePlain, "numeric#one");
        CryptoEngine.Material other = engine.protectBytes(otherDomainPlain, "numeric#two");

        assertArrayEquals(first.payload, same.payload);
        assertFalse(Arrays.equals(first.payload, other.payload));
        assertArrayEquals(new byte[8], firstPlain);
        assertArrayEquals(new byte[8], samePlain);
        assertArrayEquals(new byte[8], otherDomainPlain);
    }

    @Test
    void numericMaterialRejectsMoreThanEightBytesAndClearsInput() {
        CryptoConfig config = TestCryptoValues.config();
        byte[] oversized = new byte[9];
        Arrays.fill(oversized, (byte) 0x5a);
        assertThrows(
                IllegalArgumentException.class,
                () -> new CryptoEngine(config).protectBytes(oversized, "numeric#oversized"));
        assertArrayEquals(new byte[9], oversized);
    }

    @Test
    void byteArrayMaterialSupportsEightKilobytesAndClearsInput() {
        CryptoConfig config = TestCryptoValues.config();
        byte[] maximum = new byte[8192];
        Arrays.fill(maximum, (byte) 0x5a);

        new CryptoEngine(config).protectByteArray(maximum, "byte-array#maximum");

        assertArrayEquals(new byte[8192], maximum);
    }

    @Test
    void byteArrayMaterialRejectsMoreThanEightKilobytesAndClearsInput() {
        CryptoConfig config = TestCryptoValues.config();
        byte[] oversized = new byte[8193];
        Arrays.fill(oversized, (byte) 0x5a);

        assertThrows(
                IllegalArgumentException.class,
                () -> new CryptoEngine(config).protectByteArray(
                        oversized, "byte-array#oversized"));

        assertArrayEquals(new byte[8193], oversized);
    }

    private static byte[] hex(String value) {
        byte[] result = new byte[value.length() / 2];
        for (int i = 0; i < result.length; i++) {
            result[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
        }
        return result;
    }

    private static String replaceLast(String value, char replacement) {
        return value.substring(0, value.length() - 1) + replacement;
    }
}
