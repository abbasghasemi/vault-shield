package dev.vaultshield.plugin;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import org.objectweb.asm.AnnotationVisitor;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

public final class BytecodeTransformSelfTest {
    private static final String SECRET = "BYTECODE_PLAINTEXT_MUST_DISAPPEAR_42";
    private static final String TEST_NATIVE_SEED =
            "21c4a33e01c88abc3b3d86be23f95df517c632763767f7cc7efeced4ff71a4aa";
    private static final String TEST_BUILD_SALT =
            "f9a04c7aab5688b2abef70db76ee6c2919d16dde379f6b20c215b118fdd9743d";
    private static final String TEST_SIGNER =
            "4c7be948fd943e2723dd50d0af219cc3d826112aa4fe5933f6e2a5677faf2419";

    public static void main(String[] args) throws Exception {
        String resource = "/dev/vaultshield/plugin/AnnotatedFixture.class";
        byte[] source;
        try (InputStream input = BytecodeTransformSelfTest.class.getResourceAsStream(resource)) {
            if (input == null) throw new AssertionError("fixture class not found");
            source = input.readAllBytes();
        }

        CryptoConfig config = CryptoConfig.create(
                TEST_NATIVE_SEED, TEST_BUILD_SALT, TEST_SIGNER, "dev.vaultshield.sample");
        ClassReader reader = new ClassReader(source);
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        reader.accept(new VaultClassVisitor(Opcodes.ASM9, writer, config, true), 0);
        byte[] transformed = writer.toByteArray();

        String raw = new String(transformed, StandardCharsets.ISO_8859_1);
        require(!raw.contains(SECRET), "plaintext remains in transformed class constant pool");
        require(!raw.contains("fixture-readable-id"), "annotation id remains in transformed class");
        require(!raw.contains("byte-array-id"), "byte[] annotation id remains in transformed class");
        require(
                !raw.contains("empty-byte-array-id"),
                "empty byte[] annotation id remains in transformed class");

        AtomicBoolean runtimeCall = new AtomicBoolean(false);
        AtomicBoolean markerAnnotation = new AtomicBoolean(false);
        Set<String> numericCalls = new HashSet<>();
        new ClassReader(transformed).accept(new ClassVisitor(Opcodes.ASM9) {
            @Override
            public MethodVisitor visitMethod(
                    int access, String name, String descriptor, String signature,
                    String[] exceptions) {
                return new MethodVisitor(Opcodes.ASM9) {
                    @Override
                    public AnnotationVisitor visitAnnotation(String descriptor, boolean visible) {
                        if ("Ldev/vaultshield/annotation/VaultShield;".equals(descriptor)) {
                            markerAnnotation.set(true);
                        }
                        return null;
                    }

                    @Override
                    public void visitLdcInsn(Object value) {
                        require(!SECRET.equals(value), "plaintext LDC remains after transform");
                    }

                    @Override
                    public void visitMethodInsn(
                            int opcode, String owner, String name, String descriptor,
                            boolean isInterface) {
                        if (opcode == Opcodes.INVOKESTATIC
                                && "dev/vaultshield/runtime/VaultRuntime".equals(owner)) {
                            if ("reveal".equals(name)) runtimeCall.set(true);
                            else numericCalls.add(name + descriptor);
                        }
                    }
                };
            }
        }, 0);
        require(runtimeCall.get(), "VaultRuntime.reveal call was not injected");
        require(numericCalls.contains("revealByte([B[B[B[B[B)B"), "byte call missing");
        require(numericCalls.contains("revealShort([B[B[B[B[B)S"), "short call missing");
        require(numericCalls.contains("revealInt([B[B[B[B[B)I"), "int call missing");
        require(numericCalls.contains("revealLong([B[B[B[B[B)J"), "long call missing");
        require(numericCalls.contains("revealFloat([B[B[B[B[B)F"), "float call missing");
        require(numericCalls.contains("revealDouble([B[B[B[B[B)D"), "double call missing");
        require(numericCalls.contains("revealBytes([B[B[B[B[B)[B"), "byte[] call missing");
        require(!markerAnnotation.get(), "protection marker was not removed");
        testMaximumByteArrayMethod(config);
        System.out.println("ASM bytecode transform self-test: PASS");
    }

    private static void testMaximumByteArrayMethod(CryptoConfig config) {
        ClassWriter sourceWriter = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        sourceWriter.visit(
                Opcodes.V17,
                Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL,
                "dev/vaultshield/plugin/MaximumByteArrayFixture",
                null,
                "java/lang/Object",
                null);
        MethodVisitor provider = sourceWriter.visitMethod(
                Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "value",
                "()[B",
                null,
                null);
        AnnotationVisitor marker = provider.visitAnnotation(
                "Ldev/vaultshield/annotation/VaultShield;", false);
        marker.visit("id", "maximum-byte-array");
        marker.visitEnd();
        provider.visitCode();
        pushInt(provider, CryptoEngine.MAX_LITERAL_BYTES);
        provider.visitIntInsn(Opcodes.NEWARRAY, Opcodes.T_BYTE);
        for (int i = 0; i < CryptoEngine.MAX_LITERAL_BYTES; i++) {
            provider.visitInsn(Opcodes.DUP);
            pushInt(provider, i);
            pushInt(provider, 0x5a);
            provider.visitInsn(Opcodes.BASTORE);
        }
        provider.visitInsn(Opcodes.ARETURN);
        provider.visitMaxs(0, 0);
        provider.visitEnd();
        sourceWriter.visitEnd();

        ClassWriter transformedWriter = new ClassWriter(
                ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        new ClassReader(sourceWriter.toByteArray()).accept(
                new VaultClassVisitor(Opcodes.ASM9, transformedWriter, config, true), 0);
        byte[] transformed = transformedWriter.toByteArray();
        require(transformed.length > 0, "maximum byte[] transformation is empty");
        new ClassReader(transformed);
    }

    private static void pushInt(MethodVisitor visitor, int value) {
        if (value >= -1 && value <= 5) {
            visitor.visitInsn(Opcodes.ICONST_0 + value);
        } else if (value >= Byte.MIN_VALUE && value <= Byte.MAX_VALUE) {
            visitor.visitIntInsn(Opcodes.BIPUSH, value);
        } else if (value >= Short.MIN_VALUE && value <= Short.MAX_VALUE) {
            visitor.visitIntInsn(Opcodes.SIPUSH, value);
        } else {
            visitor.visitLdcInsn(value);
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
