package dev.vaultshield.sample;

import dev.vaultshield.annotation.VaultShield;

/** Provider methods prevent Java and Kotlin compilers from inlining protected constants. */
public final class ProtectedValues {
    private ProtectedValues() {}

    @VaultShield(id = "sample-string")
    public static String protectedString() {
        return "Hello world";
    }

    @VaultShield(id = "sample-byte-array")
    public static byte[] protectedByteArray() {
        return new byte[] {0x00, 0x2a, -1, Byte.MIN_VALUE, Byte.MAX_VALUE};
    }

    @VaultShield(id = "sample-byte")
    public static byte protectedByte() {
        return -91;
    }

    @VaultShield(id = "sample-short")
    public static short protectedShort() {
        return -23145;
    }

    @VaultShield(id = "sample-int")
    public static int protectedInt() {
        return 0x6a39c52d;
    }

    @VaultShield(id = "sample-long")
    public static long protectedLong() {
        return -72623859790382856L;
    }

    @VaultShield(id = "sample-float")
    public static float protectedFloat() {
        return -73.625f;
    }

    @VaultShield(id = "sample-double")
    public static double protectedDouble() {
        return 918273.6455463728d;
    }
}
