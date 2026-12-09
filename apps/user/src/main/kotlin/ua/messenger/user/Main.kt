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
import java.awt.Desktop
import java.awt.desktop.QuitStrategy
import kotlin.system.exitProcess

fun main() {
    // A packaged app carries libprotocol.dylib in its resources directory; development runs point
    // JNA at the workspace's target directory through the Gradle configuration instead.
    System.getProperty("compose.application.resources.dir")?.let {
        System.setProperty("jna.library.path", it)
    }
    // the windows' menus go to the macOS menu bar
    System.setProperty("apple.laf.useScreenMenuBar", "true")
    // Cmd+Q closes the windows, as their close buttons do, rather than exiting at once
    Desktop.getDesktop().takeIf { it.isSupported(Desktop.Action.APP_QUIT_STRATEGY) }
        ?.setQuitStrategy(QuitStrategy.CLOSE_ALL_WINDOWS)
    // not exitProcess at once: the identities of the closed windows close on threads of their own
    application(exitProcessOnExit = false) {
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
    // a closing thread may start another (UserService.close): look again after each; for one
    // request timeout at most, so that a transfer in flight does not hold the quit up
    val deadline = System.currentTimeMillis() + Http.TIMEOUT.toMillis()
    while (true) {
        val left = deadline - System.currentTimeMillis()
        val closing = Thread.getAllStackTraces().keys.firstOrNull { it.name == CLOSING_THREAD }
        if (closing == null || left <= 0) break
        closing.join(left)
    }
    exitProcess(0)
}
