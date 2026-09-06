package dev.vaultshield.plugin;

import com.android.build.api.instrumentation.AsmClassVisitorFactory;
import com.android.build.api.instrumentation.ClassContext;
import com.android.build.api.instrumentation.ClassData;

import org.objectweb.asm.ClassVisitor;

public abstract class VaultClassVisitorFactory
        implements AsmClassVisitorFactory<VaultParameters> {

    @Override
    public ClassVisitor createClassVisitor(
            ClassContext classContext,
            ClassVisitor nextClassVisitor) {
        VaultParameters p = getParameters().get();
        boolean enabled = p.getEnabled().get();
        // Keep a disabled application genuinely inert: it should not need to
        // manufacture crypto material for a transform that will not inspect
        // any annotations. When enabled, getOrNull() lets CryptoConfig emit a
        // precise, stable error for each missing consumer-supplied value.
        CryptoConfig config = enabled
                ? CryptoConfig.create(
                        p.getNativeSeedHex().getOrNull(),
                        p.getBuildSaltHex().getOrNull(),
                        p.getSignerSha256Hex().getOrNull())
                : null;
        return new VaultClassVisitor(
                getInstrumentationContext().getApiVersion().get(),
                nextClassVisitor,
                config,
                enabled);
    }

    @Override
    public boolean isInstrumentable(ClassData classData) {
        String name = classData.getClassName();
        return !name.startsWith("dev.vaultshield.runtime.")
                && !name.endsWith(".R")
                && !name.contains(".R$")
                && !name.endsWith(".BuildConfig");
    }
}
