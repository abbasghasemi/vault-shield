package dev.vaultshield.plugin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

final class VaultClassVisitorTest {
    private static final String SECRET = "TRANSFORM_TEST_SECRET_63a4";

    @Test
    void removesPlaintextAndInjectsRuntimeCall() throws Exception {
        byte[] source;
        try (InputStream input = TransformFixture.class.getResourceAsStream(
                "/dev/vaultshield/plugin/TransformFixture.class")) {
            source = input.readAllBytes();
        }
        CryptoConfig config = TestCryptoValues.config();
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        new ClassReader(source).accept(
                new VaultClassVisitor(Opcodes.ASM9, writer, config, true), 0);
        byte[] transformed = writer.toByteArray();

        String raw = new String(transformed, StandardCharsets.ISO_8859_1);
        assertFalse(raw.contains(SECRET));
        assertFalse(raw.contains("readable-test-id"));

        AtomicBoolean reveal = new AtomicBoolean();
        new ClassReader(transformed).accept(new ClassVisitor(Opcodes.ASM9) {
            @Override
            public MethodVisitor visitMethod(
                    int access, String name, String descriptor, String signature,
                    String[] exceptions) {
                return new MethodVisitor(Opcodes.ASM9) {
                    @Override
                    public void visitMethodInsn(
                            int opcode, String owner, String name, String descriptor,
                            boolean isInterface) {
                        if (opcode == Opcodes.INVOKESTATIC
                                && "dev/vaultshield/runtime/VaultRuntime".equals(owner)
                                && "reveal".equals(name)) reveal.set(true);
                    }
                };
            }
        }, 0);
        assertTrue(reveal.get());
    }

    @Test
    void rejectsProviderWithWrongDescriptor() throws Exception {
        byte[] source = classBytes(InvalidTransformFixture.class);
        IllegalStateException error = assertThrows(
                IllegalStateException.class, () -> transform(source));
        assertTrue(error.getMessage().contains("supports only no-argument"));
    }

    @Test
    void rejectsProviderWithMultipleCompiledLiterals() throws Exception {
        byte[] source = classBytes(MultipleLiteralTransformFixture.class);
        IllegalStateException error = assertThrows(
                IllegalStateException.class, () -> transform(source));
        assertTrue(error.getMessage().contains("exactly one compiled literal"));
    }

    @Test
    void injectsNativeRuntimeCallsForEveryNumericPrimitive() throws Exception {
        byte[] transformed = transform(classBytes(NumericTransformFixture.class));
        String raw = new String(transformed, StandardCharsets.ISO_8859_1);
        assertFalse(raw.contains("visible-only-at-build"));

        Set<String> calls = new HashSet<>();
        new ClassReader(transformed).accept(new ClassVisitor(Opcodes.ASM9) {
            @Override
            public MethodVisitor visitMethod(
                    int access, String name, String descriptor, String signature,
                    String[] exceptions) {
                return new MethodVisitor(Opcodes.ASM9) {
                    @Override
                    public void visitMethodInsn(
                            int opcode, String owner, String name, String descriptor,
                            boolean isInterface) {
                        if (opcode == Opcodes.INVOKESTATIC
                                && "dev/vaultshield/runtime/VaultRuntime".equals(owner)) {
                            calls.add(name + descriptor);
                        }
                    }
                };
            }
        }, 0);

        assertTrue(calls.contains("revealByte([B[B[B[B[B)B"));
        assertTrue(calls.contains("revealShort([B[B[B[B[B)S"));
        assertTrue(calls.contains("revealInt([B[B[B[B[B)I"));
        assertTrue(calls.contains("revealLong([B[B[B[B[B)J"));
        assertTrue(calls.contains("revealFloat([B[B[B[B[B)F"));
        assertTrue(calls.contains("revealDouble([B[B[B[B[B)D"));
    }

    @Test
    void replacesByteArrayInitializersWithRuntimeCalls() throws Exception {
        byte[] transformed = transform(classBytes(ByteArrayTransformFixture.class));
        String raw = new String(transformed, StandardCharsets.ISO_8859_1);
        assertFalse(raw.contains("byte-array-id-visible-only-at-build"));
        assertFalse(raw.contains("empty-byte-array-id-visible-only-at-build"));

        AtomicInteger byteArrayCalls = new AtomicInteger();
        AtomicInteger providerNewArrays = new AtomicInteger();
        new ClassReader(transformed).accept(new ClassVisitor(Opcodes.ASM9) {
            @Override
            public MethodVisitor visitMethod(
                    int access, String name, String descriptor, String signature,
                    String[] exceptions) {
                if (!name.equals("byteArrayValue")) return null;
                return new MethodVisitor(Opcodes.ASM9) {
                    @Override
                    public void visitIntInsn(int opcode, int operand) {
                        if (opcode == Opcodes.NEWARRAY && operand == Opcodes.T_BYTE) {
                            providerNewArrays.incrementAndGet();
                        }
                    }

                    @Override
                    public void visitMethodInsn(
                            int opcode, String owner, String name, String descriptor,
                            boolean isInterface) {
                        if (opcode == Opcodes.INVOKESTATIC
                                && "dev/vaultshield/runtime/VaultRuntime".equals(owner)
                                && "revealBytes".equals(name)
                                && "([B[B[B[B[B)[B".equals(descriptor)) {
                            byteArrayCalls.incrementAndGet();
                        }
                    }
                };
            }
        }, 0);

        assertEquals(1, byteArrayCalls.get());
        assertEquals(5, providerNewArrays.get());
    }

    @Test
    void rejectsComputedByteArrayProvider() throws Exception {
        IllegalStateException error = assertThrows(
                IllegalStateException.class,
                () -> transform(classBytes(InvalidByteArrayTransformFixture.class)));
        assertTrue(error.getMessage().contains("exactly one literal new byte[]/byteArrayOf initializer"));
    }

    private static byte[] classBytes(Class<?> fixture) throws Exception {
        String resource = "/" + fixture.getName().replace('.', '/') + ".class";
        try (InputStream input = fixture.getResourceAsStream(resource)) {
            return input.readAllBytes();
        }
    }

    private static byte[] transform(byte[] source) {
        CryptoConfig config = TestCryptoValues.config();
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        new ClassReader(source).accept(
                new VaultClassVisitor(Opcodes.ASM9, writer, config, true), 0);
        return writer.toByteArray();
    }
}
