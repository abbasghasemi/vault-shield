package dev.vaultshield.annotation;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a no-argument protected-value provider whose single compiled literal is replaced.
 * Supported return types are String, byte[], byte, short, int, long, float, and double.
 * The Gradle plugin removes this marker from transformed bytecode.
 */
@Retention(RetentionPolicy.CLASS)
@Target(ElementType.METHOD)
public @interface VaultShield {
    /** Optional build-time domain separator; it is removed from transformed bytecode. */
    String id() default "";
}
