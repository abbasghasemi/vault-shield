package dev.vaultshield.plugin;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Build-time cryptographic material generator. It has no Android/Gradle dependency. */
final class CryptoEngine {
    private static final int MAX_NUMERIC_BYTES = 8;
    static final int MAX_LITERAL_BYTES = 8192;
    private static final byte[] WIRE_LABEL = "wire-v1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SEED_CAPSULE_LABEL =
            "seed-capsule-v1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SIGNER_CAPSULE_LABEL =
            "signer-capsule-v1".getBytes(StandardCharsets.US_ASCII);
    private final CryptoConfig config;

    CryptoEngine(CryptoConfig config) {
        this.config = config;
    }

    Material protect(String plaintext, String logicalId) {
        byte[] encoded = plaintext.getBytes(StandardCharsets.UTF_8);
        try {
            return protectBytes(encoded, logicalId, MAX_LITERAL_BYTES);
        } finally {
            Arrays.fill(encoded, (byte) 0);
        }
    }

    Material protectBytes(byte[] plaintext, String logicalId) {
        try {
            return protectBytes(plaintext, logicalId, MAX_NUMERIC_BYTES);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    Material protectByteArray(byte[] plaintext, String logicalId) {
        try {
            return protectBytes(plaintext, logicalId, MAX_LITERAL_BYTES);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    private Material protectBytes(byte[] plaintext, String logicalId, int maximumSize) {
        byte[] plain = Arrays.copyOf(plaintext, plaintext.length);
        if (plain.length > maximumSize) {
            Arrays.fill(plain, (byte) 0);
            throw new IllegalArgumentException(
                    "Protected literal exceeds the safe bytecode limit: " + logicalId);
        }

        byte[] salt = config.buildSalt();
        byte[] logical = logicalId.getBytes(StandardCharsets.UTF_8);
        byte[] share = hmacSha256(salt, label("share", logical, plain));
        byte[] nonce = Arrays.copyOf(hmacSha256(salt, label("nonce", logical, plain)), 12);
        byte[] idHash = Arrays.copyOf(sha256(label("id", logical)), 16);
        byte[] nativeSeed = config.nativeSeed();
        byte[] signerDigest = config.signerDigest();
        byte[] key = sha256(nativeSeed, share, nonce, signerDigest, idHash);
        byte[] seedMask = sha256(share, idHash, SEED_CAPSULE_LABEL);
        byte[] signerMask = sha256(share, idHash, SIGNER_CAPSULE_LABEL);
        byte[] seedCapsule = xor(nativeSeed, seedMask);
        byte[] signerCapsule = xor(signerDigest, signerMask);
        byte[] cipher = chacha20Xor(key, nonce, 1, plain);
        int prefixLength = 4 + (share[0] & 0x07);
        int suffixLength = 3 + (share[1] & 0x07);
        byte[] decoys = hmacSha256(salt, label("decoy", logical, plain));
        byte[] prefix = Arrays.copyOf(decoys, prefixLength);
        byte[] suffix = Arrays.copyOfRange(
                decoys, decoys.length - suffixLength, decoys.length);
        byte[] tag = Arrays.copyOf(
                hmacSha256(key, concat(nonce, cipher, idHash, prefix, suffix)), 16);
        byte[] raw = new byte[prefixLength + nonce.length + tag.length
                + cipher.length + suffixLength];
        int cursor = 0;
        System.arraycopy(decoys, 0, raw, cursor, prefixLength);
        cursor += prefixLength;
        System.arraycopy(nonce, 0, raw, cursor, nonce.length);
        cursor += nonce.length;
        System.arraycopy(tag, 0, raw, cursor, tag.length);
        cursor += tag.length;
        System.arraycopy(cipher, 0, raw, cursor, cipher.length);
        cursor += cipher.length;
        System.arraycopy(suffix, 0, raw, cursor, suffixLength);

        byte[] payload = applyWireMask(raw, share, idHash);
        Arrays.fill(plain, (byte) 0);
        Arrays.fill(key, (byte) 0);
        Arrays.fill(nativeSeed, (byte) 0);
        Arrays.fill(signerDigest, (byte) 0);
        Arrays.fill(seedMask, (byte) 0);
        Arrays.fill(signerMask, (byte) 0);
        Arrays.fill(salt, (byte) 0);
        Arrays.fill(logical, (byte) 0);
        Arrays.fill(nonce, (byte) 0);
        Arrays.fill(cipher, (byte) 0);
        Arrays.fill(decoys, (byte) 0);
        Arrays.fill(prefix, (byte) 0);
        Arrays.fill(suffix, (byte) 0);
        Arrays.fill(tag, (byte) 0);
        Arrays.fill(raw, (byte) 0);
        return new Material(payload, share, idHash, seedCapsule, signerCapsule);
    }

    static byte[] applyWireMask(byte[] input, byte[] share, byte[] idHash) {
        byte[] output = new byte[input.length];
        int offset = 0;
        int block = 0;
        while (offset < input.length) {
            byte[] mask = sha256(share, idHash, littleEndian(block), WIRE_LABEL);
            int count = Math.min(mask.length, input.length - offset);
            for (int i = 0; i < count; i++) {
                output[offset + i] = (byte) (input[offset + i] ^ mask[i]);
            }
            offset += count;
            block++;
        }
        return output;
    }

    static byte[] chacha20Xor(byte[] key, byte[] nonce, int counter, byte[] input) {
        if (key.length != 32 || nonce.length != 12) {
            throw new IllegalArgumentException("ChaCha20 requires a 32-byte key and 12-byte nonce");
        }
        int[] state = new int[16];
        state[0] = 0x61707865;
        state[1] = 0x3320646e;
        state[2] = 0x79622d32;
        state[3] = 0x6b206574;
        for (int i = 0; i < 8; i++) {
            state[4 + i] = readIntLE(key, i * 4);
        }
        state[12] = counter;
        state[13] = readIntLE(nonce, 0);
        state[14] = readIntLE(nonce, 4);
        state[15] = readIntLE(nonce, 8);

        byte[] output = new byte[input.length];
        byte[] stream = new byte[64];
        for (int offset = 0; offset < input.length; offset += 64) {
            int[] working = Arrays.copyOf(state, state.length);
            for (int round = 0; round < 10; round++) {
                quarterRound(working, 0, 4, 8, 12);
                quarterRound(working, 1, 5, 9, 13);
                quarterRound(working, 2, 6, 10, 14);
                quarterRound(working, 3, 7, 11, 15);
                quarterRound(working, 0, 5, 10, 15);
                quarterRound(working, 1, 6, 11, 12);
                quarterRound(working, 2, 7, 8, 13);
                quarterRound(working, 3, 4, 9, 14);
            }
            for (int i = 0; i < 16; i++) {
                writeIntLE(working[i] + state[i], stream, i * 4);
            }
            int count = Math.min(64, input.length - offset);
            for (int i = 0; i < count; i++) {
                output[offset + i] = (byte) (input[offset + i] ^ stream[i]);
            }
            state[12]++;
        }
        Arrays.fill(stream, (byte) 0);
        Arrays.fill(state, 0);
        return output;
    }

    private static void quarterRound(int[] x, int a, int b, int c, int d) {
        x[a] += x[b]; x[d] = Integer.rotateLeft(x[d] ^ x[a], 16);
        x[c] += x[d]; x[b] = Integer.rotateLeft(x[b] ^ x[c], 12);
        x[a] += x[b]; x[d] = Integer.rotateLeft(x[d] ^ x[a], 8);
        x[c] += x[d]; x[b] = Integer.rotateLeft(x[b] ^ x[c], 7);
    }

    private static int readIntLE(byte[] data, int offset) {
        return (data[offset] & 0xff)
                | ((data[offset + 1] & 0xff) << 8)
                | ((data[offset + 2] & 0xff) << 16)
                | ((data[offset + 3] & 0xff) << 24);
    }

    private static void writeIntLE(int value, byte[] data, int offset) {
        data[offset] = (byte) value;
        data[offset + 1] = (byte) (value >>> 8);
        data[offset + 2] = (byte) (value >>> 16);
        data[offset + 3] = (byte) (value >>> 24);
    }

    static byte[] sha256(byte[]... chunks) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            for (byte[] chunk : chunks) {
                digest.update(chunk);
            }
            return digest.digest();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 is unavailable", e);
        }
    }

    static byte[] hmacSha256(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 is unavailable", e);
        }
    }

    static byte[] concat(byte[]... chunks) {
        int size = 0;
        for (byte[] chunk : chunks) size += chunk.length;
        byte[] result = new byte[size];
        int offset = 0;
        for (byte[] chunk : chunks) {
            System.arraycopy(chunk, 0, result, offset, chunk.length);
            offset += chunk.length;
        }
        return result;
    }

    private static byte[] xor(byte[] left, byte[] right) {
        if (left.length != right.length) {
            throw new IllegalArgumentException("XOR inputs must have equal lengths");
        }
        byte[] result = new byte[left.length];
        for (int i = 0; i < result.length; i++) {
            result[i] = (byte) (left[i] ^ right[i]);
        }
        return result;
    }

    private static byte[] label(String label, byte[]... chunks) {
        byte[] prefix = (label + "\0").getBytes(StandardCharsets.US_ASCII);
        int size = prefix.length;
        for (byte[] chunk : chunks) size += chunk.length + 1;
        ByteBuffer buffer = ByteBuffer.allocate(size);
        buffer.put(prefix);
        for (byte[] chunk : chunks) {
            buffer.put(chunk).put((byte) 0);
        }
        return buffer.array();
    }

    private static byte[] littleEndian(int value) {
        return ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(value).array();
    }

    static final class Material {
        final byte[] payload;
        final byte[] share;
        final byte[] idHash;
        final byte[] seedCapsule;
        final byte[] signerCapsule;

        Material(
                byte[] payload,
                byte[] share,
                byte[] idHash,
                byte[] seedCapsule,
                byte[] signerCapsule) {
            this.payload = payload;
            this.share = share;
            this.idHash = idHash;
            this.seedCapsule = seedCapsule;
            this.signerCapsule = signerCapsule;
        }
    }
}
