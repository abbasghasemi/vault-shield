package dev.vaultshield.runtime;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import com.android.apksig.ApkSigner;
import com.android.apksig.KeyConfig;
import com.android.apksig.SigningCertificateLineage;

import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

public class ApkIntegrityTest {
    @ClassRule public static final TemporaryFolder temp = new TemporaryFolder();
    private static File unsigned;
    private static File v2;
    private static ApkSigner.SignerConfig first;
    private static ApkSigner.SignerConfig second;
    private static byte[] firstDigest;
    private static byte[] secondDigest;

    @BeforeClass public static void makeFixtures() throws Exception {
        first = newSigner("first");
        second = newSigner("second");
        firstDigest = certificateDigest(first);
        secondDigest = certificateDigest(second);
        unsigned = temp.newFile("unsigned.apk");
        byte[] payload = new byte[(1 << 20) + 4096];
        CRC32 crc = new CRC32();
        crc.update(payload);
        ZipEntry entry = new ZipEntry("assets/sample.bin");
        entry.setMethod(ZipEntry.STORED);
        entry.setSize(payload.length);
        entry.setCrc(crc.getValue());
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(unsigned.toPath()))) {
            zip.putNextEntry(entry);
            zip.write(payload);
            zip.closeEntry();
        }
        v2 = sign(List.of(first), false, null);
    }

    @Test public void acceptsSingleSignerV2AcrossChunkBoundary() {
        assertArrayEquals(firstDigest, ApkIntegrity.verify(v2, firstDigest, 24));
        assertArrayEquals(firstDigest, ApkIntegrity.verify(v2, firstDigest, 35));
    }

    @Test public void selectsRotatedSignerForTheDevicesSdk() throws Exception {
        SigningCertificateLineage lineage = new SigningCertificateLineage.Builder(
                lineageSigner(first), lineageSigner(second)).build();
        File rotated = sign(List.of(first, second), true, lineage);
        for (int sdk : new int[]{27, 28, 32}) {
            assertArrayEquals(firstDigest, ApkIntegrity.verify(rotated, firstDigest, sdk));
            assertThrows(SecurityException.class,
                    () -> ApkIntegrity.verify(rotated, secondDigest, sdk));
        }
        for (int sdk : new int[]{33, 35}) {
            assertArrayEquals(secondDigest, ApkIntegrity.verify(rotated, secondDigest, sdk));
            assertThrows(SecurityException.class,
                    () -> ApkIntegrity.verify(rotated, firstDigest, sdk));
        }
    }

    @Test public void rejectsWrongReportedSignerForValidApk() throws Exception {
        File resigned = sign(List.of(second), true, null);
        assertArrayEquals(secondDigest, ApkIntegrity.verify(resigned, secondDigest, 28));
        assertThrows(SecurityException.class, () -> ApkIntegrity.verify(resigned, firstDigest, 28));
    }

    @Test public void rejectsConcurrentApkSigners() throws Exception {
        File multiple = sign(List.of(first, second), false, null);
        assertThrows(SecurityException.class, () -> ApkIntegrity.verify(multiple, firstDigest, 28));
        assertThrows(SecurityException.class, () -> ApkIntegrity.verify(multiple, secondDigest, 28));
    }

    @Test public void rejectsUnsignedApk() {
        assertThrows(SecurityException.class, () -> ApkIntegrity.verify(unsigned, firstDigest, 28));
    }

    @Test public void rejectsChangedPayloadInSecondChunk() throws Exception {
        // The single STORED entry extends past the first 1 MiB content digest chunk.
        assertCorruptionRejected(Files.readAllBytes(v2.toPath()), (1 << 20) + 1024);
    }

    @Test public void rejectsChangedCentralDirectoryTimestamp() throws Exception {
        byte[] bytes = Files.readAllBytes(v2.toPath());
        assertCorruptionRejected(bytes, centralDirectory(bytes) + 12);
    }

    @Test public void rejectsStrippedV3EvenWhenV2SignatureIsStillValid() throws Exception {
        File both = sign(List.of(first), true, null);
        byte[] bytes = Files.readAllBytes(both.toPath());
        ByteBuffer fields = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        int directory = centralDirectory(bytes);
        int pair = Math.toIntExact(directory - fields.getLong(directory - 24));
        while (pair < directory - 24 && fields.getInt(pair + 8) != ApkLayout.V3) {
            pair += Math.toIntExact(8 + fields.getLong(pair));
        }
        assertEquals(ApkLayout.V3, fields.getInt(pair + 8));
        fields.putInt(pair + 8, 0);
        File stripped = temp.newFile();
        Files.write(stripped.toPath(), bytes);
        assertArrayEquals(firstDigest, ApkIntegrity.verify(stripped, firstDigest, 27));
        assertThrows(SecurityException.class, () -> ApkIntegrity.verify(stripped, firstDigest, 28));
    }

    @Test public void rejectsMalformedBlockSizesAndTrailingData() throws Exception {
        byte[] bytes = Files.readAllBytes(v2.toPath());
        int directory = centralDirectory(bytes);
        assertCorruptionRejected(bytes, directory - 24);
        byte[] appended = Files.readAllBytes(v2.toPath());
        File extra = temp.newFile();
        Files.write(extra.toPath(), java.util.Arrays.copyOf(appended, appended.length + 1));
        assertThrows(SecurityException.class, () -> ApkIntegrity.verify(extra, firstDigest, 28));
    }

    @Test public void rejectsInvalidSignatureWithUnchangedCertificateAndContents() throws Exception {
        byte[] bytes = Files.readAllBytes(v2.toPath());
        ByteBuffer fields = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        int directory = centralDirectory(bytes);
        long blockSize = fields.getLong(directory - 24);
        int firstPair = Math.toIntExact(directory - blockSize);
        assertEquals(0x7109871a, fields.getInt(firstPair + 8)); // v2 block ID
        // Skip pair header, signers length and signer length, then the signed data.
        int signedData = firstPair + 12 + 8;
        int signatures = signedData + 4 + fields.getInt(signedData);
        // Skip the signatures length, first record length, algorithm ID and signature length.
        assertCorruptionRejected(bytes, signatures + 16);
    }

    private static int centralDirectory(byte[] bytes) {
        // ZipOutputStream creates this fixture without an archive comment.
        ByteBuffer fields = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        int eocd = bytes.length - 22;
        assertEquals(0x06054b50, fields.getInt(eocd));
        int directory = fields.getInt(eocd + 16);
        assertEquals(0x02014b50, fields.getInt(directory));
        return directory;
    }

    private static void assertCorruptionRejected(byte[] bytes, int offset) throws Exception {
        bytes[offset] ^= 1;
        File corrupt = temp.newFile();
        Files.write(corrupt.toPath(), bytes);
        assertThrows(SecurityException.class, () -> ApkIntegrity.verify(corrupt, firstDigest, 28));
    }

    private static File sign(List<ApkSigner.SignerConfig> signers, boolean v3,
                             SigningCertificateLineage lineage) throws Exception {
        File output = temp.newFile();
        ApkSigner.Builder builder = new ApkSigner.Builder(signers)
                .setInputApk(unsigned).setOutputApk(output).setMinSdkVersion(24)
                .setV1SigningEnabled(false).setV2SigningEnabled(true)
                .setV3SigningEnabled(v3).setV4SigningEnabled(false);
        if (lineage != null) {
            builder.setSigningCertificateLineage(lineage).setMinSdkVersionForRotation(33);
        }
        builder.build().sign();
        return output;
    }

    private static byte[] certificateDigest(ApkSigner.SignerConfig signer) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(signer.getCertificates().get(0).getEncoded());
    }

    private static SigningCertificateLineage.SignerConfig lineageSigner(ApkSigner.SignerConfig signer) {
        return new SigningCertificateLineage.SignerConfig.Builder(
                signer.getKeyConfig(), signer.getCertificates().get(0)).build();
    }

    private static ApkSigner.SignerConfig newSigner(String alias) throws Exception {
        String keytool = File.separatorChar == '\\' ? "keytool.exe" : "keytool";
        String password = "fixture-only";
        Path store = temp.getRoot().toPath().resolve(alias + ".p12");
        Process process = new ProcessBuilder(
                Path.of(System.getProperty("java.home"), "bin", keytool).toString(),
                "-genkeypair", "-noprompt", "-storetype", "PKCS12", "-keystore", store.toString(),
                "-storepass", password, "-keypass", password, "-alias", alias, "-dname", "CN=" + alias,
                "-keyalg", "RSA", "-keysize", "2048", "-validity", "30")
                .redirectErrorStream(true).start();
        String output;
        try (InputStream stream = process.getInputStream()) {
            output = new String(stream.readAllBytes(), StandardCharsets.UTF_8);
        }
        assertEquals(output, 0, process.waitFor());
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (InputStream stream = Files.newInputStream(store)) {
            keys.load(stream, password.toCharArray());
        }
        PrivateKey key = (PrivateKey) keys.getKey(alias, password.toCharArray());
        X509Certificate cert = (X509Certificate) keys.getCertificate(alias);
        return new ApkSigner.SignerConfig.Builder(alias, new KeyConfig.Jca(key), List.of(cert)).build();
    }
}
