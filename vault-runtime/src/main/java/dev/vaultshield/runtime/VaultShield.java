package dev.vaultshield.runtime;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.os.Build;
import android.os.Debug;

import java.io.File;

/** Public initialization and risk-signal API. */
public final class VaultShield {
    private static final int SHA256_SIZE = 32;
    private static final int APP_BOUND_CAPSULE_SIZE = 33;
    private static volatile State state = new State(false, new ThreatReport(0), null, null);
    private static boolean initializing;

    private static final class State {
        final byte[] signer;
        final byte[] appSigner;
        final boolean failClosed;
        final ThreatReport report;

        State(boolean failClosed, ThreatReport report, byte[] signer, String applicationId) {
            this.failClosed = failClosed;
            this.report = report;
            this.signer = signer;
            this.appSigner = signer == null ? null : AppIdentity.derive(signer, applicationId);
        }
    }

    private VaultShield() {}

    /**
     * Reads and verifies the installed APK and splits before enabling any providers.
     * Call on a worker thread and wait for completion before using protected values.
     */
    public static synchronized ThreatReport initialize(
            Context context, SecurityPolicy policy) {
        // A custom Context or native library loader can call back on this thread.
        if (initializing) throw new IllegalStateException("Initialization already in progress");
        initializing = true;
        try {
            return initializeLocked(context, policy);
        } finally {
            initializing = false;
        }
    }

    private static ThreatReport initializeLocked(Context context, SecurityPolicy policy) {
        boolean failClosed = state.failClosed || policy == SecurityPolicy.FAIL_CLOSED;
        // Revoke the previous initialization even if a platform lookup below throws.
        state = new State(failClosed, state.report, null, null);
        if (context == null) throw new NullPointerException("context");
        if (policy == null) throw new NullPointerException("policy");

        Context appContext = context.getApplicationContext();
        if (appContext == null) appContext = context;
        String packageName = appContext.getPackageName();
        if (packageName == null || packageName.isEmpty()) throw new SecurityException("E05");
        byte[] reported = SignatureCollector.collectSha256(appContext, packageName);
        if (reported.length != SHA256_SIZE) throw new SecurityException("E05");
        byte[] signer = verifyInstalledFiles(appContext, packageName, reported);

        ThreatReport report = new ThreatReport(signalFlags());
        if (failClosed && report.hasThreats()) {
            state = new State(true, report, null, null);
            throw new SecurityException("E04:" + report.flags());
        }
        state = new State(failClosed, report, signer, packageName);
        return report;
    }

    private static byte[] verifyInstalledFiles(Context context, String packageName, byte[] reported) {
        ApplicationInfo info = context.getApplicationInfo();
        if (info == null || !packageName.equals(info.packageName) || info.sourceDir == null
                || !info.sourceDir.equals(context.getPackageCodePath())) {
            throw new SecurityException("E06");
        }
        int sdk = Build.VERSION.SDK_INT;
        byte[] signer = ApkIntegrity.verify(new File(info.sourceDir), reported, sdk);
        if (info.splitSourceDirs != null) {
            for (String path : info.splitSourceDirs) {
                if (path == null || path.isEmpty()) throw new SecurityException("E06");
                ApkIntegrity.verify(new File(path), signer, sdk);
            }
        }
        return signer;
    }

    public static ThreatReport lastReport() {
        return state.report;
    }

    // Called by JNI for every reveal, including direct calls to the native bridge.
    private static byte[] readySigner(byte[] signerCapsule) {
        State current = state;
        if (current.signer == null) throw new SecurityException("E01");
        if (current.failClosed && signalFlags() != 0) throw new SecurityException("E02");
        if (signerCapsule == null) throw new SecurityException("E10");
        if (signerCapsule.length == SHA256_SIZE) return current.signer.clone();
        if (signerCapsule.length == APP_BOUND_CAPSULE_SIZE && signerCapsule[0] == 2) {
            return current.appSigner.clone();
        }
        throw new SecurityException("E10");
    }

    private static int signalFlags() {
        int flags = VaultRuntime.nativeSignals();
        if (Debug.isDebuggerConnected() || Debug.waitingForDebugger()) {
            flags |= ThreatReport.DEBUGGER;
        }
        return flags;
    }
}
