package dev.vaultshield.plugin;

import com.android.build.api.instrumentation.FramesComputationMode;
import com.android.build.api.instrumentation.InstrumentationScope;
import com.android.build.api.variant.ApplicationAndroidComponentsExtension;
import com.android.build.gradle.AppPlugin;

import org.gradle.api.Plugin;
import org.gradle.api.Project;

public final class VaultShieldPlugin implements Plugin<Project> {
    @Override
    public void apply(Project project) {
        VaultShieldExtension extension = project.getExtensions().create(
                "vaultShield", VaultShieldExtension.class);

        extension.getEnabled().convention(true);
        extension.getNativeSeedHex().convention(
                project.getProviders().gradleProperty("vault.nativeSeed"));
        extension.getBuildSaltHex().convention(
                project.getProviders().gradleProperty("vault.buildSalt"));
        extension.getSignerSha256Hex().convention(
                project.getProviders().gradleProperty("vault.signerSha256"));

        project.getPlugins().withType(AppPlugin.class, ignored -> {
            ApplicationAndroidComponentsExtension components = project.getExtensions()
                    .getByType(ApplicationAndroidComponentsExtension.class);

            components.onVariants(components.selector().all(), variant -> {
                variant.getInstrumentation().transformClassesWith(
                        VaultClassVisitorFactory.class,
                        InstrumentationScope.ALL,
                        params -> {
                            params.getEnabled().set(extension.getEnabled());
                            params.getNativeSeedHex().set(extension.getNativeSeedHex());
                            params.getBuildSaltHex().set(extension.getBuildSaltHex());
                            params.getSignerSha256Hex().set(extension.getSignerSha256Hex());
                            params.getApplicationId().set(variant.getApplicationId());
                            return null;
                        });
                variant.getInstrumentation().setAsmFramesComputationMode(
                        FramesComputationMode.COMPUTE_FRAMES_FOR_INSTRUMENTED_METHODS);
            });
        });
    }
}
