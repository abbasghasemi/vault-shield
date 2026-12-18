package dev.vaultshield.sample;

import android.app.Application;

import java.util.concurrent.CompletableFuture;

import dev.vaultshield.runtime.SecurityPolicy;
import dev.vaultshield.runtime.ThreatReport;
import dev.vaultshield.runtime.VaultShield;

public final class VaultApp extends Application {
    private CompletableFuture<ThreatReport> initialization;

    @Override
    public void onCreate() {
        super.onCreate();
        initialization = CompletableFuture.supplyAsync(
                () -> VaultShield.initialize(this, SecurityPolicy.REPORT_ONLY));
    }

    CompletableFuture<ThreatReport> initialization() {
        return initialization;
    }
}
