// The user application for macOS (roadmap step 4): Compose for Desktop over the UniFFI bindings of
// crates/protocol, which scripts/build-rust.sh generates into apps/bindings.
import org.jetbrains.compose.desktop.application.dsl.TargetFormat
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm")
    id("org.jetbrains.compose")
    id("org.jetbrains.kotlin.plugin.compose")
    kotlin("plugin.serialization")
}

kotlin.sourceSets["main"].kotlin.srcDir("../bindings")
// IBM Plex, the apps' typeface (SIL OFL 1.1, fonts/OFL.txt), shared by both apps
sourceSets["main"].resources.srcDir("../fonts")

// Built on JDK 25 for its TLS exporter API; Kotlin 2.2 writes bytecode up to 24.
kotlin.compilerOptions.jvmTarget.set(JvmTarget.JVM_24)
java.targetCompatibility = JavaVersion.VERSION_24

dependencies {
    implementation(compose.desktop.currentOs)
    implementation(compose.material3)
    implementation("net.java.dev.jna:jna:5.17.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-swing:1.10.2")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    testImplementation(kotlin("test"))
}

// Development runs and the tests load libprotocol.dylib from the workspace's release target.
val rustLibs = "${projectDir}/../../target/release"
// and the token's library from its vendored copy
val sisp11 = "${projectDir}/../../third_party/sisp11/lib/macos-universal/libsisp11.dylib"

tasks.withType<Test> {
    useJUnitPlatform()
    systemProperty("jna.library.path", rustLibs)
    systemProperty("sisp11.path", sisp11)
}

tasks.withType<JavaExec> {
    systemProperty("jna.library.path", rustLibs)
    systemProperty("sisp11.path", sisp11)
}

compose.desktop {
    application {
        mainClass = "ua.messenger.user.MainKt"
        nativeDistributions {
            targetFormats(TargetFormat.Dmg)
            // the packaged runtime holds only these JDK modules besides the default set; the HTTP
            // client (java.net.http) is not detected on its own (`./gradlew suggestRuntimeModules`)
            modules("java.instrument", "java.net.http", "jdk.unsupported")
            packageName = "UA Messenger"
            packageVersion = "1.0.0"
            // scripts/build-rust.sh copies libprotocol.dylib here; the app points JNA at it.
            appResourcesRootDir.set(project.layout.projectDirectory.dir("../resources"))
            macOS {
                bundleID = "ua.messenger.user"
                // from the design's app icons: 16 and 32 px are its simplified small versions
                iconFile.set(project.file("icon.icns"))
            }
        }
    }
}
