// The user application for Android (roadmap step 6): Jetpack Compose over the UniFFI bindings of
// crates/protocol, with its own copy of the user app's logic. scripts/build-rust-android.sh builds
// libprotocol.so for arm64-v8a, the spec's only Android ABI, and copies it with libsisp11.so into
// src/main/jniLibs.
plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
    kotlin("plugin.serialization")
}

android {
    namespace = "ua.messenger.android"
    compileSdk = 36

    defaultConfig {
        applicationId = "ua.messenger.user"
        // API 29: TLS 1.3 and the TLS exporter (SSLSockets.exportKeyingMaterial) authentication needs
        minSdk = 29
        targetSdk = 36
        versionCode = 1
        versionName = "1.0.0"
        ndk { abiFilters += "arm64-v8a" }
    }

    sourceSets["main"].kotlin.directories += "../bindings"
    // IBM Plex, the apps' typeface (SIL OFL 1.1, fonts/OFL.txt)
    sourceSets["main"].assets.directories += "../fonts"

    // The release key comes from the environment (ANDROID_KEYSTORE, ANDROID_KEYSTORE_PASSWORD,
    // ANDROID_KEY_ALIAS, ANDROID_KEY_PASSWORD); without it the release APK is signed with the local
    // debug key, so it installs for testing but cannot update a release-signed one.
    signingConfigs {
        create("release") {
            System.getenv("ANDROID_KEYSTORE")?.let {
                storeFile = file(it)
                storePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("ANDROID_KEY_ALIAS")
                keyPassword = System.getenv("ANDROID_KEY_PASSWORD")
            }
        }
    }
    buildTypes {
        release {
            // no code shrinking: JNA and the UniFFI bindings reach classes by reflection
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName(if (System.getenv("ANDROID_KEYSTORE") != null) "release" else "debug")
        }
    }

    buildFeatures { compose = true }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    // sisp11 is loaded by path from the app's native library folder, so the libraries are extracted
    packaging { jniLibs.useLegacyPackaging = true }
}

kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }

dependencies {
    implementation(platform("androidx.compose:compose-bom:2026.06.01"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.core:core-ktx:1.17.0")
    implementation("net.java.dev.jna:jna:5.17.0@aar")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
}
