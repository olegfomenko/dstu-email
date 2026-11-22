package ua.messenger.user

import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.remember
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyShortcut
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.MenuBar
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import androidx.compose.ui.window.rememberWindowState

fun main() {
    // A packaged app carries libprotocol.dylib in its resources directory; development runs point
    // JNA at the workspace's target directory through the Gradle configuration instead.
    System.getProperty("compose.application.resources.dir")?.let {
        System.setProperty("jna.library.path", it)
    }
    // the windows' menus go to the macOS menu bar
    System.setProperty("apple.laf.useScreenMenuBar", "true")
    application {
        // each window holds its own identity; the app ends with the last one
        val windows = remember { mutableStateListOf(0) }
        for (id in windows) {
            key(id) {
                Window(
                    onCloseRequest = { windows.remove(id) },
                    title = "UA Messenger",
                    state = rememberWindowState(width = 1040.dp, height = 720.dp),
                ) {
                    MenuBar {
                        Menu("File") {
                            Item("New Window", shortcut = KeyShortcut(Key.N, meta = true)) {
                                windows.add((windows.maxOrNull() ?: 0) + 1)
                            }
                            Item("Close Window", shortcut = KeyShortcut(Key.W, meta = true)) { windows.remove(id) }
                        }
                    }
                    App()
                }
            }
        }
    }
}
