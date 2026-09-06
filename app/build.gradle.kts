plugins {
    id("com.android.application")
    id("dev.vaultshield")
}

android {
    namespace = "dev.vaultshield.sample"
    compileSdk = 37

    defaultConfig {
        applicationId = "dev.vaultshield.sample"
        minSdk = 26
        targetSdk = 37
        versionCode = 3
        versionName = "2.1.0"
    }

    signingConfigs {
        create("release") {
            storePassword = "123456"
            keyPassword = "123456"
            keyAlias = "key0"
            storeFile = file("../key.keystore")
        }
    }

    buildTypes {
        debug {
            isDebuggable = true
            signingConfig = signingConfigs.getByName("release")
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            signingConfig = signingConfigs.getByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        buildConfig = true
    }
}

vaultShield {
    enabled.set(true)
    nativeSeedHex.set(providers.gradleProperty("vault.nativeSeed"))
    buildSaltHex.set(providers.gradleProperty("vault.buildSalt"))
    signerSha256Hex.set(providers.gradleProperty("vault.signerSha256"))
}

dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.85.2")
    implementation(project(":vault-runtime"))
}
