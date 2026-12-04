// The Kotlin apps over the UniFFI bindings of crates/protocol: the CA app and the user app for
// macOS, and the user app for Android when an Android SDK is found.
pluginManagement {
    repositories {
        gradlePluginPortal()
        google()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "apps"
include("ca", "user")

// The Android app needs the Android SDK: ANDROID_HOME, local.properties' sdk.dir, or the default
// place Android Studio installs it; without one the macOS apps build alone.
val androidSdk = System.getenv("ANDROID_HOME")
    ?: file("local.properties").takeIf { it.isFile }?.readLines()
        ?.firstOrNull { it.startsWith("sdk.dir=") }?.substringAfter("=")
    ?: "${System.getProperty("user.home")}/Library/Android/sdk"
if (file(androidSdk).isDirectory) {
    if (!file("local.properties").isFile) file("local.properties").writeText("sdk.dir=$androidSdk\n")
    include("android")
}
