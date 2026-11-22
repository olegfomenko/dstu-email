package ua.messenger.ca

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp
import java.io.File
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import javax.swing.JFileChooser
import ua.messenger.protocol.RevocationReason

private val DATE: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZoneOffset.UTC)

private fun date(seconds: Long): String = DATE.format(Instant.ofEpochSecond(seconds))

private fun date(seconds: ULong): String = date(seconds.toLong())

private fun chooseDirectory(title: String): File? {
    val chooser = JFileChooser().apply {
        dialogTitle = title
        fileSelectionMode = JFileChooser.DIRECTORIES_ONLY
    }
    return if (chooser.showOpenDialog(null) == JFileChooser.APPROVE_OPTION) chooser.selectedFile else null
}

private fun chooseFile(title: String, save: Boolean): File? {
    val chooser = JFileChooser().apply {
        dialogTitle = title
        fileSelectionMode = JFileChooser.FILES_ONLY
    }
    val result = if (save) chooser.showSaveDialog(null) else chooser.showOpenDialog(null)
    return if (result == JFileChooser.APPROVE_OPTION) chooser.selectedFile else null
}

@Composable
fun App() {
    val scope = rememberCoroutineScope()
    val model = remember { CaModel(scope) }
    MaterialTheme {
        Surface(Modifier.fillMaxSize()) {
            Column(Modifier.fillMaxSize().padding(16.dp)) {
                if (model.ca == null) OpenScreen(model) else Workspace(model)
                model.message?.let {
                    Spacer(Modifier.height(8.dp))
                    HorizontalDivider()
                    Text(it, Modifier.padding(top = 8.dp), color = MaterialTheme.colorScheme.primary)
                }
            }
        }
    }
}

/** A folder field with a chooser button. */
@Composable
private fun FolderField(label: String, value: String, onChange: (String) -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        OutlinedTextField(value, onChange, Modifier.weight(1f), label = { Text(label) }, singleLine = true)
        Spacer(Modifier.width(8.dp))
        OutlinedButton(onClick = { chooseDirectory(label)?.let { onChange(it.absolutePath) } }) { Text("Choose…") }
    }
}

@Composable
private fun OpenScreen(model: CaModel) {
    var dir by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("") }
    var serverName by remember { mutableStateOf("") }
    var days by remember { mutableStateOf("3650") }
    var restoreKey by remember { mutableStateOf("") }

    Text("Certification authority", style = MaterialTheme.typography.headlineSmall)
    Spacer(Modifier.height(16.dp))
    FolderField("CA folder", dir) { dir = it }
    Spacer(Modifier.height(8.dp))
    Text(
        "An existing CA folder is opened with its key from the keychain, or with the wrapping key of its backup. " +
            "A new folder gets a new CA and the server's TLS certificate, with the names and validity below.",
        style = MaterialTheme.typography.bodySmall,
    )
    Spacer(Modifier.height(16.dp))
    Row {
        OutlinedTextField(name, { name = it }, Modifier.weight(2f), label = { Text("CA name (new CA)") }, singleLine = true)
        Spacer(Modifier.width(8.dp))
        OutlinedTextField(
            serverName, { serverName = it }, Modifier.weight(2f),
            label = { Text("Server DNS name (new CA)") }, singleLine = true,
        )
        Spacer(Modifier.width(8.dp))
        OutlinedTextField(days, { days = it }, Modifier.weight(1f), label = { Text("Validity, days") }, singleLine = true)
    }
    Spacer(Modifier.height(8.dp))
    OutlinedTextField(
        restoreKey, { restoreKey = it }, Modifier.fillMaxWidth(),
        label = { Text("Wrapping key (a restored backup only)") }, singleLine = true,
    )
    Spacer(Modifier.height(16.dp))
    Button(
        enabled = dir.isNotBlank() && !model.busy,
        onClick = { model.openOrCreate(File(dir), name, serverName, days.toIntOrNull() ?: 3650, restoreKey) },
    ) { Text("Open or create") }
}

@Composable
private fun ColumnScope.Workspace(model: CaModel) {
    var tab by remember { mutableStateOf(0) }
    val info = model.info
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(info?.subject ?: "", style = MaterialTheme.typography.titleMedium)
            if (info != null) {
                Text("valid ${date(info.notBefore)} to ${date(info.notAfter)}", style = MaterialTheme.typography.bodySmall)
            }
        }
        TextButton(onClick = { model.close() }) { Text("Close") }
    }
    Spacer(Modifier.height(8.dp))
    TabRow(selectedTabIndex = tab) {
        listOf("Users", "Revocation", "Server").forEachIndexed { i, title ->
            Tab(selected = tab == i, onClick = { tab = i }, text = { Text(title) })
        }
    }
    Spacer(Modifier.height(16.dp))
    when (tab) {
        0 -> UsersScreen(model)
        1 -> RevocationScreen(model)
        else -> ServerScreen(model)
    }
}

@Composable
private fun ColumnScope.UsersScreen(model: CaModel) {
    var displayName by remember { mutableStateOf("") }
    var dir by remember { mutableStateOf("") }
    var days by remember { mutableStateOf("730") }
    val clipboard = LocalClipboardManager.current

    Text("Enroll a user", style = MaterialTheme.typography.titleMedium)
    Spacer(Modifier.height(8.dp))
    Row {
        OutlinedTextField(displayName, { displayName = it }, Modifier.weight(2f), label = { Text("Display name") }, singleLine = true)
        Spacer(Modifier.width(8.dp))
        OutlinedTextField(days, { days = it }, Modifier.weight(1f), label = { Text("Validity, days") }, singleLine = true)
    }
    Spacer(Modifier.height(8.dp))
    FolderField("Identity folder (new)", dir) { dir = it }
    Spacer(Modifier.height(8.dp))
    Row {
        Button(
            enabled = displayName.isNotBlank() && dir.isNotBlank() && !model.busy,
            onClick = { model.enroll(File(dir), displayName.trim(), days.toIntOrNull() ?: 730) },
        ) { Text("Enroll") }
        Spacer(Modifier.width(8.dp))
        OutlinedButton(
            enabled = !model.busy,
            onClick = { chooseDirectory("Identity folder to list on the server")?.let { model.uploadPair(it) } },
        ) { Text("Upload a pair from a folder…") }
    }
    model.lastEnrolment?.let { e ->
        Spacer(Modifier.height(12.dp))
        Card {
            Column(Modifier.padding(12.dp)) {
                Text("Enrolled ${e.displayName}", style = MaterialTheme.typography.titleSmall)
                SelectionContainer { Text("UserID ${e.userId}") }
                Text("Identity folder ${e.dir.absolutePath}")
                Spacer(Modifier.height(8.dp))
                Text(
                    "Wrapping key of the identity folder, shown once. The user needs it to open the identity; " +
                        "hand it over with the folder and do not keep it here.",
                    style = MaterialTheme.typography.bodySmall,
                )
                SelectionContainer { Text(e.wrappingKeyHex, style = MaterialTheme.typography.bodySmall) }
                Spacer(Modifier.height(8.dp))
                Row {
                    OutlinedButton(onClick = { clipboard.setText(AnnotatedString(e.wrappingKeyHex)) }) { Text("Copy key") }
                    Spacer(Modifier.width(8.dp))
                    Button(enabled = !model.busy, onClick = { model.uploadPair(e.dir) }) { Text("Upload pair to the server") }
                    Spacer(Modifier.width(8.dp))
                    TextButton(onClick = { model.lastEnrolment = null }) { Text("Dismiss") }
                }
            }
        }
    }
    Spacer(Modifier.height(16.dp))
    Text("Issued (${model.issued.size})", style = MaterialTheme.typography.titleMedium)
    LazyColumn(Modifier.fillMaxWidth().weight(1f)) {
        items(model.issued, key = { it.userId }) { u ->
            Row(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(u.displayName)
                    SelectionContainer { Text(u.userId, style = MaterialTheme.typography.bodySmall) }
                }
                Text("until ${date(u.notAfter)}", style = MaterialTheme.typography.bodySmall)
                if (u.revoked) {
                    Spacer(Modifier.width(12.dp))
                    Text("revoked", color = MaterialTheme.colorScheme.error)
                }
            }
            HorizontalDivider()
        }
    }
}

@Composable
private fun ColumnScope.RevocationScreen(model: CaModel) {
    val selected = remember { mutableStateOf(setOf<String>()) }
    var reason by remember { mutableStateOf(RevocationReason.KEY_COMPROMISE) }
    val active = model.issued.filter { !it.revoked }

    Text("Revoke users", style = MaterialTheme.typography.titleMedium)
    Spacer(Modifier.height(8.dp))
    Row(horizontalArrangement = Arrangement.spacedBy(16.dp), verticalAlignment = Alignment.CenterVertically) {
        RevocationReason.entries.forEach { r ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                RadioButton(selected = reason == r, onClick = { reason = r })
                Text(r.name.lowercase().replace('_', ' '))
            }
        }
    }
    LazyColumn(Modifier.fillMaxWidth().weight(1f)) {
        items(active, key = { it.userId }) { u ->
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Checkbox(
                    checked = u.userId in selected.value,
                    onCheckedChange = { on ->
                        selected.value = if (on) selected.value + u.userId else selected.value - u.userId
                    },
                )
                Column {
                    Text(u.displayName)
                    Text(u.userId, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
    Spacer(Modifier.height(8.dp))
    Row {
        Button(
            enabled = selected.value.isNotEmpty() && !model.busy,
            onClick = {
                model.revoke(selected.value.toList(), reason)
                selected.value = emptySet()
            },
        ) { Text("Revoke selected") }
        Spacer(Modifier.width(8.dp))
        Button(enabled = model.lastCrl != null && !model.busy, onClick = { model.uploadCrl() }) { Text("Upload CRL") }
        Spacer(Modifier.width(8.dp))
        OutlinedButton(
            enabled = model.lastCrl != null && !model.busy,
            onClick = { chooseFile("Save CRL (DER)", save = true)?.let { model.saveCrl(it) } },
        ) { Text("Save CRL…") }
    }
}

@Composable
private fun ServerScreen(model: CaModel) {
    val ca = model.ca ?: return
    val current = model.server
    var host by remember(current) { mutableStateOf(current?.host ?: ca.state.serverName) }
    var port by remember(current) { mutableStateOf(current?.port?.toString() ?: "8443") }
    val clipboard = LocalClipboardManager.current

    Text("Server ${ca.state.serverName}", style = MaterialTheme.typography.titleMedium)
    Spacer(Modifier.height(8.dp))
    Text(
        "Export the server files into the server's env/ and start it, then connect. The TLS certificate is " +
            "pinned. Uploads may also be done from another machine with the files this app produces.",
        style = MaterialTheme.typography.bodySmall,
    )
    Spacer(Modifier.height(8.dp))
    Row(verticalAlignment = Alignment.CenterVertically) {
        OutlinedTextField(host, { host = it }, Modifier.weight(2f), label = { Text("Host") }, singleLine = true)
        Spacer(Modifier.width(8.dp))
        OutlinedTextField(port, { port = it }, Modifier.weight(1f), label = { Text("Port") }, singleLine = true)
    }
    Spacer(Modifier.height(8.dp))
    Row {
        val p = port.toIntOrNull()?.takeIf { it in 1..65535 }
        Button(enabled = host.isNotBlank() && p != null && !model.busy, onClick = { p?.let { model.connect(host.trim(), it) } }) {
            Text(if (current == null) "Connect" else "Reconnect")
        }
        Spacer(Modifier.width(8.dp))
        OutlinedButton(enabled = !model.busy && current != null, onClick = { model.disconnect() }) { Text("Unset") }
    }
    Spacer(Modifier.height(16.dp))
    Row {
        OutlinedButton(
            enabled = !model.busy,
            onClick = { chooseDirectory("Folder for the server files")?.let { model.exportServerFiles(it) } },
        ) { Text("Export server files…") }
        Spacer(Modifier.width(8.dp))
        OutlinedButton(
            enabled = !model.busy,
            onClick = { chooseDirectory("Folder for the CA backup")?.let { model.backup(it) } },
        ) { Text("Back up CA…") }
    }
    model.backupKey?.let { key ->
        Spacer(Modifier.height(12.dp))
        Card {
            Column(Modifier.padding(12.dp)) {
                Text(
                    "Wrapping key of the backup, shown once. Keep it apart from the backup; the backup opens with it.",
                    style = MaterialTheme.typography.bodySmall,
                )
                SelectionContainer { Text(key, style = MaterialTheme.typography.bodySmall) }
                Spacer(Modifier.height(8.dp))
                Row {
                    OutlinedButton(onClick = { clipboard.setText(AnnotatedString(key)) }) { Text("Copy key") }
                    Spacer(Modifier.width(8.dp))
                    TextButton(onClick = { model.backupKey = null }) { Text("Dismiss") }
                }
            }
        }
    }
}
