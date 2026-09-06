package dev.vaultshield.sample;

import android.app.Application;

import dev.vaultshield.runtime.SecurityPolicy;
import dev.vaultshield.runtime.VaultShield;

public final class VaultApp extends Application {
    @Override
    public void onCreate() {
        super.onCreate();
        // Production should normally send the report to a risk-aware backend.
        VaultShield.initialize(this, SecurityPolicy.REPORT_ONLY);
    }
}
