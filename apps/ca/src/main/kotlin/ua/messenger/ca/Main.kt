package ua.messenger.ca

import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import androidx.compose.ui.window.rememberWindowState

fun main() {
    // A packaged app carries libprotocol.dylib in its resources directory; development runs point
    // JNA at the workspace's target directory through the Gradle configuration instead.
    System.getProperty("compose.application.resources.dir")?.let {
        System.setProperty("jna.library.path", it)
    }
    application {
        Window(
            onCloseRequest = ::exitApplication,
            title = "UA Messenger CA",
            state = rememberWindowState(width = 1040.dp, height = 720.dp),
        ) {
            App()
        }
    }
}
