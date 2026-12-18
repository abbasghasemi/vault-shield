package dev.vaultshield.sample;

import android.app.Activity;
import android.os.Bundle;
import android.view.Gravity;
import android.widget.ScrollView;
import android.widget.TextView;

import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;

import dev.vaultshield.runtime.ThreatReport;
import dev.vaultshield.runtime.VaultShield;

public final class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        TextView text = new TextView(this);
        text.setTextIsSelectable(true);
        text.setGravity(Gravity.CENTER);
        text.setPadding(48, 48, 48, 48);
        text.setTextSize(17);
        text.setText("Verifying application…");
        ScrollView view = new ScrollView(this);
        view.addView(text);
        setContentView(view);
        VaultApp app = (VaultApp) getApplication();
        app.initialization().whenCompleteAsync((report, failure) -> {
            if (isFinishing() || isDestroyed()) return;
            if (failure != null) {
                text.setText(error(failure.getCause() == null ? failure : failure.getCause()));
                return;
            }
            text.setText(renderStatus());
        }, this::runOnUiThread);
    }

    private String androidKey() {
        AndroidAttestation androidAttestation = new AndroidAttestation();
        androidAttestation.generateAttestedKey(
                "OoFqtHe1ZzZBtpoopYkLReTw0qzhwuZ9".getBytes(StandardCharsets.UTF_8),
                "TxeqDcDay4CUXG4XXs9GqC2eOBhI2Ftk".getBytes(StandardCharsets.UTF_8)
        );
        X509Certificate x509Certificate = androidAttestation.getCertificateChain().get(0);
        LocalAttestationVerifier.Result parse = LocalAttestationVerifier.parse(x509Certificate);
        return LocalAttestationVerifier.resultToString(parse);
    }

    private String renderStatus() {
        try {
            return success(ProtectedValues.protectedString(), ProtectedValues.protectedByte());
        } catch (Exception e) {
            return error(e);
        }
    }

    static String success(String string, byte pbyte) {
        ThreatReport report = VaultShield.lastReport();
        return "VaultShield active\n\n"
                + "Protected string: " + string + '\n'
                + "Protected byte: " + pbyte + '\n'
                + "Runtime signals: " + report.signals();
    }

    static String error(Throwable error) {
        return "VaultShield rejected the protected value:\n"
                + error.getClass().getSimpleName() + ": " + error.getMessage();
    }
}
