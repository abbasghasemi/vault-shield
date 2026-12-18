package dev.vaultshield.runtime;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.List;

/** Revalidates the installed file against the current signer reported by Android. */
final class ApkIntegrity {
    private ApkIntegrity() {}

    static byte[] verify(File apk, byte[] reportedSha256, int sdk) {
        try (RandomAccessFile file = new RandomAccessFile(apk, "r")) {
            ApkLayout layout = ApkLayout.read(file);
            Signer signer = selectSigner(layout, sdk);
            return signer.verify(file, layout, reportedSha256, sdk);
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            throw new SecurityException("E06", e);
        }
    }

    private static Signer selectSigner(ApkLayout layout, int sdk) {
        // A hybrid v3.2 signature requires two keys. This runtime pins exactly one.
        if (sdk >= 37) require(layout.block(ApkLayout.V32) == null);
        ByteBuffer v31 = layout.block(ApkLayout.V31);
        ByteBuffer v3 = layout.block(ApkLayout.V3);
        if (sdk >= 33 && v31 != null) {
            Signer rotated = findSigner(v31, sdk, ApkLayout.V31);
            // A rotation may target a future SDK. The v3 block covers earlier devices.
            if (rotated != null) return rotated;
            require(v3 != null);
        }
        Signer signer = sdk >= 28 && v3 != null
                ? findSigner(v3, sdk, ApkLayout.V3)
                : findSigner(layout.block(ApkLayout.V2), sdk, ApkLayout.V2);
        require(signer != null);
        return signer;
    }

    private static Signer findSigner(ByteBuffer block, int sdk, int scheme) {
        require(block != null);
        boolean v3 = scheme != ApkLayout.V2;
        ByteBuffer signers = field(block);
        require(!block.hasRemaining() && signers.hasRemaining());
        Signer selected = null;
        while (signers.hasRemaining()) {
            ByteBuffer signer = field(signers);
            ByteBuffer signedData = field(signer);
            int min = v3 ? signer.getInt() : 0;
            int max = v3 ? signer.getInt() : Integer.MAX_VALUE;
            require(min >= 0 && max >= min);
            if (sdk < min || sdk > max) continue;
            require(selected == null);
            ByteBuffer signatures = field(signer);
            byte[] publicKey = bytes(field(signer));
            selected = new Signer(signedData, signatures, publicKey, scheme, min, max);
            require(!signer.hasRemaining());
        }
        return selected;
    }

    private static final class Signer {
        final ByteBuffer signedData;
        final ByteBuffer signatures;
        final byte[] publicKey;
        final int scheme;
        final int min;
        final int max;

        Signer(ByteBuffer signedData, ByteBuffer signatures, byte[] publicKey,
               int scheme, int min, int max) {
            this.signedData = signedData;
            this.signatures = signatures;
            this.publicKey = publicKey;
            this.scheme = scheme;
            this.min = min;
            this.max = max;
        }

        byte[] verify(RandomAccessFile file, ApkLayout layout, byte[] reportedSha256, int sdk)
                throws IOException, GeneralSecurityException {
            List<Integer> ids = new ArrayList<>();
            Algorithm best = null;
            ByteBuffer signature = null;
            while (signatures.hasRemaining()) {
                ByteBuffer record = field(signatures);
                int id = record.getInt();
                require(ids.size() < 64 && !ids.contains(id));
                ids.add(id);
                Algorithm candidate = Algorithm.forId(id);
                if (candidate == null) continue;
                ByteBuffer value = field(record);
                require(!record.hasRemaining());
                if (best == null || candidate.bits > best.bits) {
                    best = candidate;
                    signature = value;
                }
            }
            require(best != null);
            best.verify(publicKey, signedData.duplicate(), bytes(signature));

            ByteBuffer digests = field(signedData);
            byte[] expected = null;
            for (int id : ids) {
                ByteBuffer record = field(digests);
                require(record.getInt() == id);
                if (id == best.id) {
                    expected = bytes(field(record));
                    require(!record.hasRemaining());
                }
            }
            require(!digests.hasRemaining() && expected != null);
            ByteBuffer certificates = field(signedData);
            byte[] certificate = bytes(field(certificates));
            if (scheme != ApkLayout.V2) {
                require(signedData.getInt() == min && signedData.getInt() == max);
            }
            verifySchemeAttributes(field(signedData), sdk);
            // Some v2 signers append an empty length-prefixed field.
            if (scheme == ApkLayout.V2 && signedData.remaining() == 4) {
                require(signedData.getInt() == 0);
            }
            require(!signedData.hasRemaining());

            byte[] actual = MessageDigest.getInstance("SHA-256").digest(certificate);
            require(MessageDigest.isEqual(actual, reportedSha256));
            PublicKey leaf = CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(certificate)).getPublicKey();
            require(MessageDigest.isEqual(leaf.getEncoded(), publicKey));
            require(MessageDigest.isEqual(expected, layout.digest(file, "SHA-" + best.bits)));
            return actual;
        }

        private void verifySchemeAttributes(ByteBuffer attributes, int sdk) {
            // Android verifies the rotation lineage at install. Here the signed attributes
            // prevent accepting an older block after the stronger one was removed.
            while (attributes.hasRemaining()) {
                ByteBuffer attribute = field(attributes);
                int id = attribute.getInt();
                if (scheme == ApkLayout.V2 && id == 0xbeeff00d && sdk >= 28) {
                    require(attribute.getInt() != 3);
                }
                if (scheme == ApkLayout.V3 && id == 0x559f8b02 && sdk >= 33) {
                    require(sdk < attribute.getInt());
                }
            }
        }
    }

    // APK Signature Scheme v2/v3 algorithms that authenticate chunked content digests.
    private enum Algorithm {
        RSA_PSS_256(0x0101, "RSA", 256),
        RSA_PSS_512(0x0102, "RSA", 512),
        RSA_256(0x0103, "RSA", 256),
        RSA_512(0x0104, "RSA", 512),
        EC_256(0x0201, "EC", 256),
        EC_512(0x0202, "EC", 512),
        DSA_256(0x0301, "DSA", 256);

        final int id;
        final String keyType;
        final int bits;

        Algorithm(int id, String keyType, int bits) {
            this.id = id;
            this.keyType = keyType;
            this.bits = bits;
        }

        static Algorithm forId(int id) {
            for (Algorithm algorithm : values()) {
                if (algorithm.id == id) return algorithm;
            }
            return null;
        }

        void verify(byte[] encodedKey, ByteBuffer data, byte[] signature)
                throws GeneralSecurityException {
            PublicKey key = KeyFactory.getInstance(keyType)
                    .generatePublic(new X509EncodedKeySpec(encodedKey));
            boolean pss = this == RSA_PSS_256 || this == RSA_PSS_512;
            Signature verifier;
            if (pss) {
                try {
                    verifier = Signature.getInstance("RSASSA-PSS");
                } catch (NoSuchAlgorithmException unavailable) {
                    verifier = Signature.getInstance("SHA" + bits + "withRSA/PSS");
                }
            } else {
                String type = keyType.equals("EC") ? "ECDSA" : keyType;
                verifier = Signature.getInstance("SHA" + bits + "with" + type);
            }
            verifier.initVerify(key);
            if (pss) {
                String hash = "SHA-" + bits;
                verifier.setParameter(new PSSParameterSpec(
                        hash, "MGF1", new MGF1ParameterSpec(hash), bits / 8, 1));
            }
            verifier.update(data);
            require(verifier.verify(signature));
        }
    }

    private static ByteBuffer field(ByteBuffer input) {
        int length = input.getInt();
        require(length >= 0 && length <= input.remaining());
        ByteBuffer view = input.slice().order(ByteOrder.LITTLE_ENDIAN);
        view.limit(length);
        input.position(input.position() + length);
        return view;
    }

    private static byte[] bytes(ByteBuffer field) {
        byte[] result = new byte[field.remaining()];
        field.get(result);
        return result;
    }

    private static void require(boolean valid) {
        if (!valid) throw new SecurityException("Invalid APK signing data");
    }
}
