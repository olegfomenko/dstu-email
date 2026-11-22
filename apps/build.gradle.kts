// The CA application for macOS (roadmap step 3): Compose for Desktop over the UniFFI bindings of
// crates/protocol, which scripts/build-rust.sh generates into src/main/kotlin/ua/messenger/protocol.
import org.jetbrains.compose.desktop.application.dsl.TargetFormat

plugins {
    kotlin("jvm") version "2.2.20"
    id("org.jetbrains.compose") version "1.9.3"
    id("org.jetbrains.kotlin.plugin.compose") version "2.2.20"
    kotlin("plugin.serialization") version "2.2.20"
}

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
val rustLibs = "${projectDir}/../target/release"

tasks.withType<Test> {
    useJUnitPlatform()
    systemProperty("jna.library.path", rustLibs)
}

tasks.withType<JavaExec> {
    systemProperty("jna.library.path", rustLibs)
}

compose.desktop {
    application {
        mainClass = "ua.messenger.ca.MainKt"
        nativeDistributions {
            targetFormats(TargetFormat.Dmg)
            packageName = "UA Messenger CA"
            packageVersion = "1.0.0"
            // scripts/build-rust.sh copies libprotocol.dylib here; the app points JNA at it.
            appResourcesRootDir.set(project.layout.projectDirectory.dir("resources"))
            macOS {
                bundleID = "ua.messenger.ca"
            }
        }
    }
}
