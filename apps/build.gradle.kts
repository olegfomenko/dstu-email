// Plugin versions for the apps; each app's own build file applies them. The Android plugin is
// declared here too, so that the Kotlin plugin and it share a class loader.
plugins {
    id("com.android.application") version "9.0.1" apply false
    kotlin("jvm") version "2.2.20" apply false
    id("org.jetbrains.compose") version "1.9.3" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.2.20" apply false
    kotlin("plugin.serialization") version "2.2.20" apply false
}

// The user app authenticates with the TLS exporter of JDK 25 (ExtendedSSLSession).
check(JavaVersion.current() >= JavaVersion.VERSION_25) {
    "the apps need Gradle on a JDK 25, found ${JavaVersion.current()}: install one " +
        "(brew install --cask corretto@25) or set JAVA_HOME to it"
}
