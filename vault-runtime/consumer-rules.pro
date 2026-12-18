# Only this deliberately neutral bridge has a fixed name for dynamic JNI registration.
-keep,allowoptimization class q0.n {
    private static final java.lang.Class STATE_OWNER;
    public static native byte[] a(byte[], byte[], byte[], byte[], byte[]);
    public static native int b();
    public static native byte c(byte[], byte[], byte[], byte[], byte[]);
    public static native short d(byte[], byte[], byte[], byte[], byte[]);
    public static native int e(byte[], byte[], byte[], byte[], byte[]);
    public static native long f(byte[], byte[], byte[], byte[], byte[]);
    public static native float g(byte[], byte[], byte[], byte[], byte[]);
    public static native double h(byte[], byte[], byte[], byte[], byte[]);
}

-keepclassmembers class dev.vaultshield.runtime.VaultShield {
    private static byte[] readySigner(byte[]);
}
