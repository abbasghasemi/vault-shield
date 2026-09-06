package dev.vaultshield.plugin;

import org.objectweb.asm.AnnotationVisitor;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

final class VaultClassVisitor extends ClassVisitor {
    private static final String PROTECTION_ANNOTATION =
            "Ldev/vaultshield/annotation/VaultShield;";
    private static final String RUNTIME_OWNER = "dev/vaultshield/runtime/VaultRuntime";

    private final CryptoConfig config;
    private final boolean enabled;
    private String owner;

    VaultClassVisitor(int api, ClassVisitor delegate, CryptoConfig config, boolean enabled) {
        super(api, delegate);
        this.config = config;
        this.enabled = enabled;
    }

    @Override
    public void visit(
            int version,
            int access,
            String name,
            String signature,
            String superName,
            String[] interfaces) {
        owner = name;
        super.visit(version, access, name, signature, superName, interfaces);
    }

    @Override
    public MethodVisitor visitMethod(
            int access,
            String name,
            String descriptor,
            String signature,
            String[] exceptions) {
        MethodVisitor delegate = super.visitMethod(access, name, descriptor, signature, exceptions);
        return new ProtectedMethodVisitor(
                api, delegate, owner, name, descriptor, config, enabled);
    }

    private enum ValueKind {
        STRING("()Ljava/lang/String;", "reveal", "([B[B[B[B[B)Ljava/lang/String;"),
        BYTE_ARRAY("()[B", "revealBytes", "([B[B[B[B[B)[B"),
        BYTE("()B", "revealByte", "([B[B[B[B[B)B"),
        SHORT("()S", "revealShort", "([B[B[B[B[B)S"),
        INT("()I", "revealInt", "([B[B[B[B[B)I"),
        LONG("()J", "revealLong", "([B[B[B[B[B)J"),
        FLOAT("()F", "revealFloat", "([B[B[B[B[B)F"),
        DOUBLE("()D", "revealDouble", "([B[B[B[B[B)D");

        final String providerDescriptor;
        final String runtimeMethod;
        final String runtimeDescriptor;

        ValueKind(
                String providerDescriptor,
                String runtimeMethod,
                String runtimeDescriptor) {
            this.providerDescriptor = providerDescriptor;
            this.runtimeMethod = runtimeMethod;
            this.runtimeDescriptor = runtimeDescriptor;
        }

        static ValueKind forAnnotation(String annotation, String methodDescriptor) {
            if (!PROTECTION_ANNOTATION.equals(annotation)) return null;
            if ("()[Ljava/lang/Byte;".equals(methodDescriptor)) {
                throw new IllegalStateException(
                        "@VaultShield supports Kotlin ByteArray (JVM byte[]), not "
                                + "Array<Byte> (boxed java.lang.Byte[]): " + methodDescriptor);
            }
            for (ValueKind kind : values()) {
                if (kind.providerDescriptor.equals(methodDescriptor)) return kind;
            }
            throw new IllegalStateException(
                    "@VaultShield supports only no-argument String, byte[], byte, short, "
                            + "int, long, float, or double providers: " + methodDescriptor);
        }

        boolean acceptsIntegerConstant() {
            return this == BYTE || this == SHORT || this == INT;
        }
    }

    private static final class ProtectedMethodVisitor extends MethodVisitor {
        private final String owner;
        private final String methodName;
        private final String methodDescriptor;
        private final CryptoEngine engine;
        private final boolean enabled;
        private ValueKind kind;
        private String annotationId = "";
        private int transformed;
        private ByteArrayState byteArrayState;
        private byte[] byteArrayValue;
        private int byteArrayIndex;
        private int pendingByteValue;
        private int byteArrayLocal = -1;
        private boolean byteArrayUsesLocal;

        ProtectedMethodVisitor(
                int api,
                MethodVisitor delegate,
                String owner,
                String methodName,
                String methodDescriptor,
                CryptoConfig config,
                boolean enabled) {
            super(api, delegate);
            this.owner = owner;
            this.methodName = methodName;
            this.methodDescriptor = methodDescriptor;
            this.engine = enabled ? new CryptoEngine(config) : null;
            this.enabled = enabled;
        }

        @Override
        public AnnotationVisitor visitAnnotation(String descriptor, boolean visible) {
            if (!enabled) return super.visitAnnotation(descriptor, visible);
            ValueKind found = ValueKind.forAnnotation(descriptor, methodDescriptor);
            if (found == null) return super.visitAnnotation(descriptor, visible);
            if (kind != null) {
                throw new IllegalStateException(
                        "Only one Vault protection annotation is allowed on "
                                + owner + '.' + methodName + methodDescriptor);
            }
            kind = found;
            if (kind == ValueKind.BYTE_ARRAY) byteArrayState = ByteArrayState.EXPECT_LENGTH;
            // The marker and its readable id are intentionally absent from output bytecode.
            return new AnnotationVisitor(api) {
                @Override
                public void visit(String name, Object value) {
                    if ("id".equals(name) && value instanceof String) {
                        annotationId = (String) value;
                    }
                }
            };
        }

        @Override
        public void visitInsn(int opcode) {
            if (kind == ValueKind.BYTE_ARRAY) {
                if (opcode >= Opcodes.ICONST_M1 && opcode <= Opcodes.ICONST_5) {
                    acceptByteArrayInteger(opcode - Opcodes.ICONST_0);
                    return;
                }
                if (opcode == Opcodes.DUP
                        && byteArrayState == ByteArrayState.EXPECT_ELEMENT_OR_RETURN
                        && !byteArrayUsesLocal
                        && byteArrayIndex < byteArrayValue.length) {
                    byteArrayState = ByteArrayState.EXPECT_INDEX;
                    return;
                }
                if (opcode == Opcodes.BASTORE
                        && byteArrayState == ByteArrayState.EXPECT_STORE) {
                    byteArrayValue[byteArrayIndex++] = (byte) pendingByteValue;
                    byteArrayState = byteArrayUsesLocal
                            ? ByteArrayState.EXPECT_LOCAL_ELEMENT_OR_RETURN
                            : ByteArrayState.EXPECT_ELEMENT_OR_RETURN;
                    return;
                }
                if (opcode == Opcodes.ARETURN
                        && (byteArrayState == ByteArrayState.EXPECT_ELEMENT_OR_RETURN
                        || byteArrayState == ByteArrayState.EXPECT_LOCAL_RETURN)
                        && byteArrayIndex == byteArrayValue.length) {
                    protect(byteArrayValue);
                    byteArrayState = ByteArrayState.DONE;
                    super.visitInsn(opcode);
                    return;
                }
                throw invalidByteArray("unexpected opcode " + opcode);
            }
            if (kind != null) {
                if (kind.acceptsIntegerConstant()
                        && opcode >= Opcodes.ICONST_M1 && opcode <= Opcodes.ICONST_5) {
                    protect(Integer.valueOf(opcode - Opcodes.ICONST_0));
                    return;
                }
                if (kind == ValueKind.LONG
                        && opcode >= Opcodes.LCONST_0 && opcode <= Opcodes.LCONST_1) {
                    protect(Long.valueOf(opcode - Opcodes.LCONST_0));
                    return;
                }
                if (kind == ValueKind.FLOAT
                        && opcode >= Opcodes.FCONST_0 && opcode <= Opcodes.FCONST_2) {
                    protect(Float.valueOf(opcode - Opcodes.FCONST_0));
                    return;
                }
                if (kind == ValueKind.DOUBLE
                        && opcode >= Opcodes.DCONST_0 && opcode <= Opcodes.DCONST_1) {
                    protect(Double.valueOf(opcode - Opcodes.DCONST_0));
                    return;
                }
                if (isExpectedReturn(opcode)) {
                    if (transformed != 1) {
                        throw invalidProviderInstruction(
                                "return appeared before the single literal");
                    }
                    super.visitInsn(opcode);
                    return;
                }
                throw invalidProviderInstruction("unexpected opcode " + opcode);
            }
            super.visitInsn(opcode);
        }

        @Override
        public void visitIntInsn(int opcode, int operand) {
            if (kind == ValueKind.BYTE_ARRAY) {
                if (opcode == Opcodes.NEWARRAY
                        && operand == Opcodes.T_BYTE
                        && byteArrayState == ByteArrayState.EXPECT_NEW_ARRAY) {
                    byteArrayValue = new byte[pendingByteValue];
                    byteArrayIndex = 0;
                    byteArrayState = ByteArrayState.EXPECT_ELEMENT_OR_RETURN;
                    return;
                }
                if (opcode == Opcodes.BIPUSH || opcode == Opcodes.SIPUSH) {
                    acceptByteArrayInteger(operand);
                    return;
                }
                throw invalidByteArray("unexpected integer opcode " + opcode);
            }
            if (kind != null && kind.acceptsIntegerConstant()
                    && (opcode == Opcodes.BIPUSH || opcode == Opcodes.SIPUSH)) {
                protect(Integer.valueOf(operand));
                return;
            }
            if (kind != null) {
                throw invalidProviderInstruction("unexpected integer opcode " + opcode);
            }
            super.visitIntInsn(opcode, operand);
        }

        @Override
        public void visitLdcInsn(Object value) {
            if (kind == ValueKind.BYTE_ARRAY) {
                if (value instanceof Integer) {
                    acceptByteArrayInteger(((Integer) value).intValue());
                    return;
                }
                throw invalidByteArray("non-integer LDC literal");
            }
            if (kind == ValueKind.STRING && value instanceof String) {
                protect(value);
                return;
            }
            if (kind != null && kind.acceptsIntegerConstant() && value instanceof Integer) {
                protect(value);
                return;
            }
            if ((kind == ValueKind.LONG && value instanceof Long)
                    || (kind == ValueKind.FLOAT && value instanceof Float)
                    || (kind == ValueKind.DOUBLE && value instanceof Double)) {
                protect(value);
                return;
            }
            if (kind != null) {
                throw invalidProviderInstruction("unsupported LDC literal");
            }
            super.visitLdcInsn(value);
        }

        @Override
        public void visitInvokeDynamicInsn(
                String name,
                String descriptor,
                Handle bootstrapMethodHandle,
                Object... bootstrapMethodArguments) {
            if (kind != null) {
                throw new IllegalStateException(
                        "Protected providers cannot contain invokedynamic instructions: "
                                + owner + '.' + methodName);
            }
            super.visitInvokeDynamicInsn(
                    name, descriptor, bootstrapMethodHandle, bootstrapMethodArguments);
        }

        @Override
        public void visitVarInsn(int opcode, int varIndex) {
            if (kind == ValueKind.BYTE_ARRAY) {
                if (opcode == Opcodes.ASTORE
                        && byteArrayState == ByteArrayState.EXPECT_ELEMENT_OR_RETURN
                        && !byteArrayUsesLocal
                        && (byteArrayIndex == 0
                        || byteArrayIndex == byteArrayValue.length)) {
                    byteArrayLocal = varIndex;
                    byteArrayUsesLocal = true;
                    byteArrayState = ByteArrayState.EXPECT_LOCAL_ELEMENT_OR_RETURN;
                    return;
                }
                if (opcode == Opcodes.ALOAD
                        && byteArrayState == ByteArrayState.EXPECT_LOCAL_ELEMENT_OR_RETURN
                        && varIndex == byteArrayLocal) {
                    byteArrayState = byteArrayIndex == byteArrayValue.length
                            ? ByteArrayState.EXPECT_LOCAL_RETURN
                            : ByteArrayState.EXPECT_INDEX;
                    return;
                }
                throw invalidByteArray("unexpected variable opcode " + opcode);
            }
            rejectProtectedInstruction("variable opcode " + opcode);
            super.visitVarInsn(opcode, varIndex);
        }

        @Override
        public void visitTypeInsn(int opcode, String type) {
            rejectProtectedInstruction("type opcode " + opcode);
            super.visitTypeInsn(opcode, type);
        }

        @Override
        public void visitFieldInsn(int opcode, String owner, String name, String descriptor) {
            rejectProtectedInstruction("field opcode " + opcode);
            super.visitFieldInsn(opcode, owner, name, descriptor);
        }

        @Override
        public void visitMethodInsn(
                int opcode,
                String owner,
                String name,
                String descriptor,
                boolean isInterface) {
            rejectProtectedInstruction("method call " + owner + '.' + name);
            super.visitMethodInsn(opcode, owner, name, descriptor, isInterface);
        }

        @Override
        public void visitJumpInsn(int opcode, Label label) {
            rejectProtectedInstruction("jump opcode " + opcode);
            super.visitJumpInsn(opcode, label);
        }

        @Override
        public void visitIincInsn(int varIndex, int increment) {
            rejectProtectedInstruction("increment opcode");
            super.visitIincInsn(varIndex, increment);
        }

        @Override
        public void visitTableSwitchInsn(
                int min, int max, Label dflt, Label... labels) {
            rejectProtectedInstruction("table switch");
            super.visitTableSwitchInsn(min, max, dflt, labels);
        }

        @Override
        public void visitLookupSwitchInsn(
                Label dflt, int[] keys, Label[] labels) {
            rejectProtectedInstruction("lookup switch");
            super.visitLookupSwitchInsn(dflt, keys, labels);
        }

        @Override
        public void visitMultiANewArrayInsn(String descriptor, int dimensions) {
            rejectProtectedInstruction("multi-dimensional array");
            super.visitMultiANewArrayInsn(descriptor, dimensions);
        }

        @Override
        public void visitTryCatchBlock(
                Label start,
                Label end,
                Label handler,
                String type) {
            rejectProtectedInstruction("try/catch block");
            super.visitTryCatchBlock(start, end, handler, type);
        }

        @Override
        public void visitEnd() {
            if (kind != null && !kind.providerDescriptor.equals(methodDescriptor)) {
                throw new IllegalStateException(
                        "Protection annotation does not match provider return type: "
                                + owner + '.' + methodName + methodDescriptor);
            }
            if (kind != null && transformed != 1) {
                throw new IllegalStateException(
                        "Protected provider must contain exactly one compiled literal, but found "
                                + transformed + ": " + owner + '.' + methodName + methodDescriptor);
            }
            super.visitEnd();
        }

        private void protect(Object value) {
            String logicalId = owner + '#' + methodName + methodDescriptor
                    + '#' + annotationId + '#' + kind.name() + '#' + transformed;
            CryptoEngine.Material material;
            if (kind == ValueKind.STRING) {
                material = engine.protect((String) value, logicalId);
            } else if (kind == ValueKind.BYTE_ARRAY) {
                material = engine.protectByteArray((byte[]) value, logicalId);
            } else {
                material = engine.protectBytes(encodeNumber(value), logicalId);
            }
            pushByteArray(material.payload);
            pushByteArray(material.share);
            pushByteArray(material.idHash);
            pushByteArray(material.seedCapsule);
            pushByteArray(material.signerCapsule);
            super.visitMethodInsn(
                    Opcodes.INVOKESTATIC,
                    RUNTIME_OWNER,
                    kind.runtimeMethod,
                    kind.runtimeDescriptor,
                    false);
            transformed++;
        }

        private void acceptByteArrayInteger(int value) {
            switch (byteArrayState) {
                case EXPECT_LENGTH:
                    if (value < 0 || value > CryptoEngine.MAX_LITERAL_BYTES) {
                        throw invalidByteArray(
                                "length must be between 0 and "
                                        + CryptoEngine.MAX_LITERAL_BYTES);
                    }
                    pendingByteValue = value;
                    byteArrayState = ByteArrayState.EXPECT_NEW_ARRAY;
                    return;
                case EXPECT_INDEX:
                    if (value != byteArrayIndex) {
                        throw invalidByteArray(
                                "expected element index " + byteArrayIndex + " but found " + value);
                    }
                    byteArrayState = ByteArrayState.EXPECT_VALUE;
                    return;
                case EXPECT_VALUE:
                    if (value < Byte.MIN_VALUE || value > Byte.MAX_VALUE) {
                        throw invalidByteArray("element is outside the byte range: " + value);
                    }
                    pendingByteValue = value;
                    byteArrayState = ByteArrayState.EXPECT_STORE;
                    return;
                default:
                    throw invalidByteArray("unexpected integer literal " + value);
            }
        }

        private void rejectProtectedInstruction(String instruction) {
            if (kind == ValueKind.BYTE_ARRAY) throw invalidByteArray(instruction);
            if (kind != null) throw invalidProviderInstruction(instruction);
        }

        private boolean isExpectedReturn(int opcode) {
            switch (kind) {
                case STRING:
                    return opcode == Opcodes.ARETURN;
                case BYTE:
                case SHORT:
                case INT:
                    return opcode == Opcodes.IRETURN;
                case LONG:
                    return opcode == Opcodes.LRETURN;
                case FLOAT:
                    return opcode == Opcodes.FRETURN;
                case DOUBLE:
                    return opcode == Opcodes.DRETURN;
                default:
                    return false;
            }
        }

        private IllegalStateException invalidProviderInstruction(String reason) {
            return new IllegalStateException(
                    "@VaultShield provider must contain exactly one compiled literal and "
                            + "a direct return (" + reason + "): "
                            + owner + '.' + methodName + methodDescriptor);
        }

        private IllegalStateException invalidByteArray(String reason) {
            return new IllegalStateException(
                    "@VaultShield byte[] provider must return exactly one literal "
                            + "new byte[]/byteArrayOf initializer (" + reason + "): "
                            + owner + '.' + methodName + methodDescriptor);
        }

        private byte[] encodeNumber(Object value) {
            switch (kind) {
                case BYTE:
                    int byteValue = ((Integer) value).intValue();
                    if (byteValue < Byte.MIN_VALUE || byteValue > Byte.MAX_VALUE) {
                        throw outOfRange(byteValue);
                    }
                    return new byte[] {(byte) byteValue};
                case SHORT:
                    int shortValue = ((Integer) value).intValue();
                    if (shortValue < Short.MIN_VALUE || shortValue > Short.MAX_VALUE) {
                        throw outOfRange(shortValue);
                    }
                    return ByteBuffer.allocate(2).order(ByteOrder.LITTLE_ENDIAN)
                            .putShort((short) shortValue).array();
                case INT:
                    return ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN)
                            .putInt(((Integer) value).intValue()).array();
                case LONG:
                    return ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
                            .putLong(((Long) value).longValue()).array();
                case FLOAT:
                    return ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN)
                            .putInt(Float.floatToRawIntBits(((Float) value).floatValue())).array();
                case DOUBLE:
                    return ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
                            .putLong(Double.doubleToRawLongBits(((Double) value).doubleValue())).array();
                default:
                    throw new IllegalStateException("Not a numeric value kind");
            }
        }

        private IllegalStateException outOfRange(int value) {
            return new IllegalStateException(
                    value + " is outside the " + kind.name().toLowerCase()
                            + " range in " + owner + '.' + methodName);
        }

        private void pushByteArray(byte[] bytes) {
            pushInt(bytes.length);
            super.visitIntInsn(Opcodes.NEWARRAY, Opcodes.T_BYTE);
            for (int i = 0; i < bytes.length; i++) {
                super.visitInsn(Opcodes.DUP);
                pushInt(i);
                pushInt(bytes[i]);
                super.visitInsn(Opcodes.BASTORE);
            }
        }

        private void pushInt(int value) {
            if (value >= -1 && value <= 5) {
                super.visitInsn(Opcodes.ICONST_0 + value);
            } else if (value >= Byte.MIN_VALUE && value <= Byte.MAX_VALUE) {
                super.visitIntInsn(Opcodes.BIPUSH, value);
            } else if (value >= Short.MIN_VALUE && value <= Short.MAX_VALUE) {
                super.visitIntInsn(Opcodes.SIPUSH, value);
            } else {
                super.visitLdcInsn(value);
            }
        }

        private enum ByteArrayState {
            EXPECT_LENGTH,
            EXPECT_NEW_ARRAY,
            EXPECT_ELEMENT_OR_RETURN,
            EXPECT_LOCAL_ELEMENT_OR_RETURN,
            EXPECT_LOCAL_RETURN,
            EXPECT_INDEX,
            EXPECT_VALUE,
            EXPECT_STORE,
            DONE
        }
    }
}
