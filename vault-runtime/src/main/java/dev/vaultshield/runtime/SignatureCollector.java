package dev.vaultshield.runtime;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;

import java.security.MessageDigest;

final class SignatureCollector {
    private SignatureCollector() {}

    @SuppressWarnings("deprecation")
    static byte[] collectSha256(Context context, String packageName) {
        try {
            PackageManager pm = context.getPackageManager();
            Signature current;
            if (Build.VERSION.SDK_INT >= 28) {
                PackageInfo info = pm.getPackageInfo(
                        packageName, PackageManager.GET_SIGNING_CERTIFICATES);
                if (info.signingInfo == null || info.signingInfo.hasMultipleSigners()) {
                    return new byte[0];
                }
                Signature[] history = info.signingInfo.getSigningCertificateHistory();
                if (history == null || history.length == 0) return new byte[0];
                // Android orders its verified signing lineage from oldest to current.
                current = history[history.length - 1];
            } else {
                PackageInfo info = pm.getPackageInfo(
                        packageName, PackageManager.GET_SIGNATURES);
                if (info.signatures == null || info.signatures.length != 1) return new byte[0];
                current = info.signatures[0];
            }
            if (current == null) return new byte[0];
            byte[] certificate = current.toByteArray();
            if (certificate == null || certificate.length == 0) return new byte[0];
            return MessageDigest.getInstance("SHA-256").digest(certificate);
        } catch (Exception ignored) {
            return new byte[0];
        }
    }
}
