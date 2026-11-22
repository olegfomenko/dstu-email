// The Kotlin apps for macOS over the UniFFI bindings of crates/protocol: the CA app, the user app.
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
