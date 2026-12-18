plugins {
    id("com.android.library")
    id("maven-publish")
}

group = "dev.vaultshield"
version = providers.fileContents(layout.projectDirectory.file("../VERSION")).asText.get().trim()

android {
    namespace = "dev.vaultshield.runtime"
    compileSdk = 37
    ndkVersion = "28.2.13676358"

    defaultConfig {
        minSdk = 23
        consumerProguardFiles("consumer-rules.pro")
        externalNativeBuild {
            cmake {
                cppFlags += listOf("-std=c++17")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    // The AAR is application-agnostic. The consuming app supplies all three
    // VaultShield inputs when its own bytecode is transformed.
    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "4.1.2"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    testImplementation("junit:junit:4.13.2")
    testImplementation("com.android.tools.build:apksig:9.2.1")
}

publishing {
    repositories {
        mavenLocal()
    }
}

afterEvaluate {
    publishing {
        publications {
            register<MavenPublication>("release") {
                from(components["release"])
                groupId = "dev.vaultshield"
                artifactId = "vault-runtime"
                version = project.version.toString()
                pom {
                    name.set("VaultShield Android Runtime")
                    description.set("Application-agnostic Android runtime for the VaultShield transform.")
                    licenses {
                        license {
                            name.set("The Apache Software License, Version 2.0")
                            url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                            distribution.set("repo")
                        }
                    }
                }
            }
        }
    }
}
