// Plugin versions for both apps; each app's own build file applies them.
plugins {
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
