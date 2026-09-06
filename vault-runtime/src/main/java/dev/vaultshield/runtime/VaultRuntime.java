package dev.vaultshield.runtime;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import q0.n;

/** Bytecode target used by the compile-time transform. */
public final class VaultRuntime {
    private static final int SIGNER_DIGEST_SIZE = 32;
    private static volatile byte[] signerDigests;
    private static volatile boolean initialized;
    private static volatile boolean failClosed;

    private VaultRuntime() {}

    static void initialize(byte[] digests, boolean shouldFailClosed) {
        if (digests == null || digests.length == 0
                || digests.length % SIGNER_DIGEST_SIZE != 0) {
            throw new SecurityException("E05");
        }
        byte[] copy = digests.clone();
        byte[] old = signerDigests;
        signerDigests = copy;
        failClosed = shouldFailClosed;
        initialized = true;
        if (old != null) Arrays.fill(old, (byte) 0);
    }

    public static String reveal(
            byte[] payload,
            byte[] share,
            byte[] idHash,
            byte[] seedCapsule,
            byte[] signerCapsule) {
        byte[] clear = n.a(
                payload, share, idHash, seedCapsule, signerCapsule, readySigners());
        if (clear == null) throw new SecurityException("E03");
        try {
            return new String(clear, StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(clear, (byte) 0);
        }
    }

    /** Returns a fresh mutable plaintext array; the caller must wipe it after final use. */
    public static byte[] revealBytes(
            byte[] payload,
            byte[] share,
            byte[] idHash,
            byte[] seedCapsule,
            byte[] signerCapsule) {
        byte[] clear = n.a(
                payload, share, idHash, seedCapsule, signerCapsule, readySigners());
        if (clear == null) throw new SecurityException("E03");
        return clear;
    }

    public static byte revealByte(
            byte[] payload, byte[] share, byte[] idHash,
            byte[] seedCapsule, byte[] signerCapsule) {
        return n.c(payload, share, idHash, seedCapsule, signerCapsule, readySigners());
    }

    public static short revealShort(
            byte[] payload, byte[] share, byte[] idHash,
            byte[] seedCapsule, byte[] signerCapsule) {
        return n.d(payload, share, idHash, seedCapsule, signerCapsule, readySigners());
    }

    public static int revealInt(
            byte[] payload, byte[] share, byte[] idHash,
            byte[] seedCapsule, byte[] signerCapsule) {
        return n.e(payload, share, idHash, seedCapsule, signerCapsule, readySigners());
    }

    public static long revealLong(
            byte[] payload, byte[] share, byte[] idHash,
            byte[] seedCapsule, byte[] signerCapsule) {
        return n.f(payload, share, idHash, seedCapsule, signerCapsule, readySigners());
    }

    public static float revealFloat(
            byte[] payload, byte[] share, byte[] idHash,
            byte[] seedCapsule, byte[] signerCapsule) {
        return n.g(payload, share, idHash, seedCapsule, signerCapsule, readySigners());
    }

    public static double revealDouble(
            byte[] payload, byte[] share, byte[] idHash,
            byte[] seedCapsule, byte[] signerCapsule) {
        return n.h(payload, share, idHash, seedCapsule, signerCapsule, readySigners());
    }

    static int nativeSignals() {
        return n.b();
    }

    private static byte[] readySigners() {
        if (!initialized) throw new SecurityException("E01");
        byte[] signers = currentSigners();
        if (failClosed && n.b() != 0) throw new SecurityException("E02");
        return signers;
    }

    private static byte[] currentSigners() {
        byte[] signers = signerDigests;
        if (signers == null) throw new SecurityException("E01");
        return signers;
    }
}
