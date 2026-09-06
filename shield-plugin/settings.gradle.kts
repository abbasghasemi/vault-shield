pluginManagement {
    repositories {
        google()
        mavenCentral()
        maven {
            url = uri("https://maven.myket.ir")
        }
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
        maven {
            url = uri("https://maven.myket.ir")
        }
    }
}

rootProject.name = "vaultshield-gradle-plugin"
