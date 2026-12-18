plugins {
    `java-gradle-plugin`
    `maven-publish`
}

group = "dev.vaultshield"
version = providers.fileContents(layout.projectDirectory.file("../VERSION")).asText.get().trim()

java {
    withSourcesJar()
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(17))
    }
}

dependencies {
    compileOnly("com.android.tools.build:gradle-api:9.2.1")
    implementation("org.ow2.asm:asm:9.10.1")

    testImplementation(platform("org.junit:junit-bom:6.1.3"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

sourceSets {
    named("test") {
        // Compile fixtures against the production annotation to prevent test-only API drift.
        java.srcDir("../vault-runtime/src/main/java")
        java.include("dev/vaultshield/annotation/VaultShield.java")
        java.include("dev/vaultshield/plugin/**")
    }
}

gradlePlugin {
    plugins {
        create("vaultShield") {
            id = "dev.vaultshield"
            implementationClass = "dev.vaultshield.plugin.VaultShieldPlugin"
            displayName = "VaultShield Android Value Protection"
            description = "Rewrites annotated Android string and numeric providers into signer-bound native calls."
        }
    }
}

publishing {
    repositories {
        mavenLocal()
    }
}

tasks.test {
    useJUnitPlatform()
}
