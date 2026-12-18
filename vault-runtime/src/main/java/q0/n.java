package q0;

import dev.vaultshield.NativeLoader;
import dev.vaultshield.runtime.VaultShield;

/** Fixed, neutral JNI registration surface. Application code must not call it directly. */
public final class n {
    // JNI resolves the verified state through this class literal so R8 can rename its owner.
    private static final Class<?> STATE_OWNER = VaultShield.class;

    static {
        NativeLoader.proxyHandler().loadLibrary("n0");
    }

    private n() {}

    public static native byte[] a(
            byte[] p, byte[] s, byte[] i, byte[] k, byte[] e);
    public static native int b();
    public static native byte c(
            byte[] p, byte[] s, byte[] i, byte[] k, byte[] e);
    public static native short d(
            byte[] p, byte[] s, byte[] i, byte[] k, byte[] e);
    public static native int e(
            byte[] p, byte[] s, byte[] i, byte[] k, byte[] e);
    public static native long f(
            byte[] p, byte[] s, byte[] i, byte[] k, byte[] e);
    public static native float g(
            byte[] p, byte[] s, byte[] i, byte[] k, byte[] e);
    public static native double h(
            byte[] p, byte[] s, byte[] i, byte[] k, byte[] e);
}
