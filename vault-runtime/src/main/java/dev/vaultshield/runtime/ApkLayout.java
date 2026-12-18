package dev.vaultshield.runtime;

import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

/** Framing and chunked content digests shared by APK Signature Schemes v2 and v3. */
final class ApkLayout {
    static final int V2 = 0x7109871a;
    static final int V3 = 0xf05368c0;
    static final int V31 = 0x1b93ad61;
    static final int V32 = 0x70e1c89f;

    private static final int EOCD_HEADER = 22;
    private static final int MAX_COMMENT = 0xffff;
    private static final int CHUNK_SIZE = 1024 * 1024;
    // Unknown pairs (for example source stamps or alignment padding) are skipped in place.
    private static final int MAX_SCHEME_BYTES = 2 * 1024 * 1024;
    private static final int MAX_PAIRS = 4096;

    private final long blockStart;
    private final long directoryStart;
    private final long directorySize;
    private final byte[] digestEocd;
    private final Map<Integer, byte[]> schemes;

    private ApkLayout(long blockStart, long directoryStart, long directorySize,
                      byte[] digestEocd, Map<Integer, byte[]> schemes) {
        this.blockStart = blockStart;
        this.directoryStart = directoryStart;
        this.directorySize = directorySize;
        this.digestEocd = digestEocd;
        this.schemes = schemes;
    }

    static ApkLayout read(RandomAccessFile file) throws IOException {
        long length = file.length();
        int tailSize = (int) Math.min(length, EOCD_HEADER + MAX_COMMENT);
        ByteBuffer tail = readAt(file, length - tailSize, tailSize);
        int end = tailSize - EOCD_HEADER;
        while (end >= 0) {
            if (tail.getInt(end) == 0x06054b50
                    && (tail.getShort(end + 20) & 0xffff) == tailSize - end - EOCD_HEADER) {
                break;
            }
            end--;
        }
        if (end < 0) throw new IOException("Missing ZIP end of central directory");
        long eocdStart = length - tailSize + end;
        if (tail.getShort(end + 4) != 0 || tail.getShort(end + 6) != 0
                || tail.getShort(end + 8) != tail.getShort(end + 10)) {
            throw new IOException("Multi-disk APK");
        }
        if (eocdStart >= 20 && readAt(file, eocdStart - 20, 4).getInt() == 0x07064b50) {
            throw new IOException("Unsupported ZIP64 APK");
        }
        long directoryStart = tail.getInt(end + 16) & 0xffffffffL;
        long directorySize = tail.getInt(end + 12) & 0xffffffffL;
        if (directoryStart < 32 || directoryStart + directorySize != eocdStart) {
            throw new IOException("Invalid APK central directory bounds");
        }
        ByteBuffer footer = readAt(file, directoryStart - 24, 24);
        long blockSize = footer.getLong();
        // The two little-endian uint64 values encode the ASCII magic "APK Sig Block 42".
        if (footer.getLong() != 0x20676953204b5041L || footer.getLong() != 0x3234206b636f6c42L
                || blockSize < 24 || blockSize > directoryStart - 8) {
            throw new IOException("Invalid APK signing block footer");
        }
        long blockStart = directoryStart - blockSize - 8;
        if (readAt(file, blockStart, 8).getLong() != blockSize) {
            throw new IOException("Inconsistent APK signing block sizes");
        }
        Map<Integer, byte[]> schemes = readPairs(file, blockStart + 8, directoryStart - 24);

        // In the signed view, the central directory starts where the signing block was inserted.
        byte[] digestEocd = Arrays.copyOfRange(tail.array(), end, tailSize);
        ByteBuffer.wrap(digestEocd).order(ByteOrder.LITTLE_ENDIAN).putInt(16, (int) blockStart);
        return new ApkLayout(blockStart, directoryStart, directorySize, digestEocd, schemes);
    }

    private static Map<Integer, byte[]> readPairs(RandomAccessFile file, long start, long end)
            throws IOException {
        Map<Integer, byte[]> schemes = new HashMap<>();
        int count = 0;
        for (long offset = start; offset < end; ) {
            if (++count > MAX_PAIRS || end - offset < 12) {
                throw new IOException("Invalid APK signing block entries");
            }
            ByteBuffer pair = readAt(file, offset, 12);
            long size = pair.getLong();
            int id = pair.getInt();
            if (size < 4 || size > end - offset - 8) {
                throw new IOException("Invalid APK signing block entry length");
            }
            if (id == V2 || id == V3 || id == V31 || id == V32) {
                long payloadSize = size - 4;
                if (schemes.containsKey(id) || payloadSize == 0 || payloadSize > MAX_SCHEME_BYTES) {
                    throw new IOException("Invalid or duplicate APK signature scheme block");
                }
                byte[] payload = new byte[(int) payloadSize];
                file.readFully(payload);
                schemes.put(id, payload);
            }
            offset += 8 + size;
        }
        return schemes;
    }

    ByteBuffer block(int id) {
        byte[] bytes = schemes.get(id);
        return bytes == null ? null
                : ByteBuffer.wrap(bytes).asReadOnlyBuffer().order(ByteOrder.LITTLE_ENDIAN);
    }

    byte[] digest(RandomAccessFile file, String algorithm) throws IOException, GeneralSecurityException {
        if (!"SHA-256".equals(algorithm) && !"SHA-512".equals(algorithm)) {
            throw new GeneralSecurityException("Unsupported APK chunk digest");
        }
        long fileSize = directoryStart + directorySize + digestEocd.length;
        if (file.length() != fileSize) throw new IOException("APK size changed");
        MessageDigest combined = MessageDigest.getInstance(algorithm);
        MessageDigest chunk = MessageDigest.getInstance(algorithm);
        // Each section starts a new chunk, including the EOCD and its possible ZIP comment.
        int chunks = chunkCount(blockStart) + chunkCount(directorySize) + 1;
        prefix(combined, 0x5a, chunks);
        byte[] scratch = new byte[64 * 1024];
        file.seek(0);
        hashSection(file, blockStart, scratch, chunk, combined);
        file.seek(directoryStart);
        hashSection(file, directorySize, scratch, chunk, combined);
        prefix(chunk, 0xa5, digestEocd.length);
        combined.update(chunk.digest(digestEocd));
        if (file.length() != fileSize) throw new IOException("APK size changed");
        return combined.digest();
    }

    private static void hashSection(RandomAccessFile file, long size, byte[] scratch,
                                    MessageDigest chunk, MessageDigest combined) throws IOException {
        while (size > 0) {
            int length = (int) Math.min(size, CHUNK_SIZE);
            prefix(chunk, 0xa5, length);
            int remaining = length;
            while (remaining > 0) {
                int n = Math.min(remaining, scratch.length);
                file.readFully(scratch, 0, n);
                chunk.update(scratch, 0, n);
                remaining -= n;
            }
            combined.update(chunk.digest());
            size -= length;
        }
    }

    private static int chunkCount(long size) {
        return (int) ((size + CHUNK_SIZE - 1) / CHUNK_SIZE);
    }

    private static void prefix(MessageDigest digest, int tag, int value) {
        digest.update((byte) tag);
        digest.update((byte) value);
        digest.update((byte) (value >>> 8));
        digest.update((byte) (value >>> 16));
        digest.update((byte) (value >>> 24));
    }

    private static ByteBuffer readAt(RandomAccessFile file, long offset, int size) throws IOException {
        byte[] bytes = new byte[size];
        file.seek(offset);
        file.readFully(bytes);
        return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
    }
}
