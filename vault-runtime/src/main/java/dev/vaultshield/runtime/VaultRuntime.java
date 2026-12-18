package dev.vaultshield.runtime;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import q0.n;

/** Bytecode target used by the compile-time transform. */
public final class VaultRuntime {
    private VaultRuntime() {}

    public static String reveal(
            byte[] payload,
            byte[] share,
            byte[] idHash,
            byte[] seedCapsule,
            byte[] signerCapsule) {
        byte[] clear = n.a(
                payload, share, idHash, seedCapsule, signerCapsule);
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
                payload, share, idHash, seedCapsule, signerCapsule);
        if (clear == null) throw new SecurityException("E03");
        return clear;
    }

    public static byte revealByte(
            byte[] payload, byte[] share, byte[] idHash,
            byte[] seedCapsule, byte[] signerCapsule) {
        return n.c(payload, share, idHash, seedCapsule, signerCapsule);
    }

    public static short revealShort(
            byte[] payload, byte[] share, byte[] idHash,
            byte[] seedCapsule, byte[] signerCapsule) {
        return n.d(payload, share, idHash, seedCapsule, signerCapsule);
    }

    public static int revealInt(
            byte[] payload, byte[] share, byte[] idHash,
            byte[] seedCapsule, byte[] signerCapsule) {
        return n.e(payload, share, idHash, seedCapsule, signerCapsule);
    }

    public static long revealLong(
            byte[] payload, byte[] share, byte[] idHash,
            byte[] seedCapsule, byte[] signerCapsule) {
        return n.f(payload, share, idHash, seedCapsule, signerCapsule);
    }

    public static float revealFloat(
            byte[] payload, byte[] share, byte[] idHash,
            byte[] seedCapsule, byte[] signerCapsule) {
        return n.g(payload, share, idHash, seedCapsule, signerCapsule);
    }

    public static double revealDouble(
            byte[] payload, byte[] share, byte[] idHash,
            byte[] seedCapsule, byte[] signerCapsule) {
        return n.h(payload, share, idHash, seedCapsule, signerCapsule);
    }

    static int nativeSignals() {
        return n.b();
    }
}
