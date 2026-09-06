package dev.vaultshield.runtime;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

final class SignatureCollector {
    private SignatureCollector() {}

    @SuppressWarnings("deprecation")
    static byte[] collectSha256(Context context) {
        try {
            PackageManager pm = context.getPackageManager();
            PackageInfo info;
            Signature[] signatures;
            if (Build.VERSION.SDK_INT >= 28) {
                info = pm.getPackageInfo(
                        context.getPackageName(), PackageManager.GET_SIGNING_CERTIFICATES);
                if (info.signingInfo == null) return new byte[0];
                signatures = info.signingInfo.hasMultipleSigners()
                        ? info.signingInfo.getApkContentsSigners()
                        : info.signingInfo.getSigningCertificateHistory();
            } else {
                info = pm.getPackageInfo(context.getPackageName(), PackageManager.GET_SIGNATURES);
                signatures = info.signatures;
            }
            if (signatures == null || signatures.length == 0) return new byte[0];

            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            List<byte[]> values = new ArrayList<>(signatures.length);
            for (Signature signature : signatures) {
                values.add(digest.digest(signature.toByteArray()));
                digest.reset();
            }
            values.sort(SignatureCollector::compareUnsigned);
            byte[] flattened = new byte[values.size() * 32];
            for (int i = 0; i < values.size(); i++) {
                System.arraycopy(values.get(i), 0, flattened, i * 32, 32);
                Arrays.fill(values.get(i), (byte) 0);
            }
            return flattened;
        } catch (Exception ignored) {
            // With release signer binding, an empty result is rejected in native code.
            return new byte[0];
        }
    }

    private static int compareUnsigned(byte[] left, byte[] right) {
        for (int i = 0; i < Math.min(left.length, right.length); i++) {
            int a = left[i] & 0xff;
            int b = right[i] & 0xff;
            if (a != b) return Integer.compare(a, b);
        }
        return Integer.compare(left.length, right.length);
    }
}
