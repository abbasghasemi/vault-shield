package dev.vaultshield.plugin;

import com.android.build.api.instrumentation.InstrumentationParameters;

import org.gradle.api.provider.Property;
import org.gradle.api.tasks.Input;

public interface VaultParameters extends InstrumentationParameters {
    @Input Property<Boolean> getEnabled();
    @Input Property<String> getNativeSeedHex();
    @Input Property<String> getBuildSaltHex();
    @Input Property<String> getSignerSha256Hex();
    @Input Property<String> getApplicationId();
}
