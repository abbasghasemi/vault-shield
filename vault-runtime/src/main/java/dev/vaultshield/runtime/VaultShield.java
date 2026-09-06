package dev.vaultshield.runtime;

import android.content.Context;
import android.os.Debug;

import java.util.Arrays;

/** Public initialization and risk-signal API. */
public final class VaultShield {
    private static volatile ThreatReport lastReport = new ThreatReport(0);

    private VaultShield() {}

    public static synchronized ThreatReport initialize(
            Context context, SecurityPolicy policy) {
        if (context == null) throw new NullPointerException("context");
        if (policy == null) throw new NullPointerException("policy");

        Context appContext = context.getApplicationContext();
        byte[] signatures = SignatureCollector.collectSha256(
                appContext == null ? context : appContext);
        try {
            VaultRuntime.initialize(signatures, policy == SecurityPolicy.FAIL_CLOSED);
        } finally {
            Arrays.fill(signatures, (byte) 0);
        }
        int flags = VaultRuntime.nativeSignals();
        if (Debug.isDebuggerConnected() || Debug.waitingForDebugger()) {
            flags |= ThreatReport.DEBUGGER;
        }
        ThreatReport report = new ThreatReport(flags);
        lastReport = report;
        if (policy == SecurityPolicy.FAIL_CLOSED && report.hasThreats()) {
            throw new SecurityException("E04:" + report.flags());
        }
        return report;
    }

    public static ThreatReport lastReport() {
        return lastReport;
    }
}
