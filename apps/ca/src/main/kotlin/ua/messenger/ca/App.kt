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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.PasswordVisualTransformation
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

/** A `.uaid` file; a saved one gets the extension when the name lacks it. */
private fun chooseIdentityFile(title: String, save: Boolean): File? {
    val file = chooseFile(title, save) ?: return null
    return if (save && file.extension != IDENTITY_EXTENSION) File(file.path + ".$IDENTITY_EXTENSION") else file
}

private fun chooseFile(title: String, save: Boolean): File? {
    val chooser = JFileChooser().apply {
        dialogTitle = title
        fileSelectionMode = JFileChooser.FILES_ONLY
    }
    val result = if (save) chooser.showSaveDialog(null) else chooser.showOpenDialog(null)
    return if (result == JFileChooser.APPROVE_OPTION) chooser.selectedFile else null
}

/** The screens before a CA is open. */
private enum class Start { CHOOSE, CREATE, OPEN }

@Composable
fun App() {
    val scope = rememberCoroutineScope()
    val model = remember { CaModel(scope) }
    var start by remember { mutableStateOf(Start.CHOOSE) }
    // after Close, the choice of create or open again
    LaunchedEffect(model.ca == null) { if (model.ca == null) start = Start.CHOOSE }
    MaterialTheme {
        Surface(Modifier.fillMaxSize()) {
            Column(Modifier.fillMaxSize().padding(16.dp)) {
                if (model.ca != null) {
                    Workspace(model)
                } else {
                    when (start) {
                        Start.CHOOSE -> ChooseScreen { start = it }
                        Start.CREATE -> CreateScreen(model) { start = Start.CHOOSE }
                        Start.OPEN -> OpenScreen(model) { start = Start.CHOOSE }
                    }
                }
                model.message?.let {
                    Spacer(Modifier.height(8.dp))
                    HorizontalDivider()
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(it, Modifier.weight(1f).padding(top = 8.dp), color = MaterialTheme.colorScheme.primary)
                        TextButton(onClick = { model.message = null }) { Text("Dismiss") }
                    }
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

/** A masked passphrase field. */
@Composable
private fun PassphraseField(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
    error: Boolean = false,
    onChange: (String) -> Unit,
) {
    OutlinedTextField(
        value, onChange, modifier, label = { Text(label) }, singleLine = true, isError = error,
        visualTransformation = PasswordVisualTransformation(),
    )
}

/** A passphrase typed twice; reports `null` until both match and are not empty. */
@Composable
private fun NewPassphrase(onChange: (String?) -> Unit) {
    var first by remember { mutableStateOf("") }
    var second by remember { mutableStateOf("") }
    fun report() = onChange(first.takeIf { it.isNotEmpty() && it == second })
    Row {
        PassphraseField("Passphrase", first, Modifier.weight(1f)) {
            first = it
            report()
        }
        Spacer(Modifier.width(8.dp))
        PassphraseField("Repeat passphrase", second, Modifier.weight(1f), error = second.isNotEmpty() && second != first) {
            second = it
            report()
        }
    }
}

@Composable
private fun ChooseScreen(go: (Start) -> Unit) {
    Text("Certification authority", style = MaterialTheme.typography.headlineSmall)
    Spacer(Modifier.height(16.dp))
    Row {
        Button(onClick = { go(Start.CREATE) }) { Text("Create a new CA") }
        Spacer(Modifier.width(8.dp))
        OutlinedButton(onClick = { go(Start.OPEN) }) { Text("Open an existing CA") }
    }
}

@Composable
private fun CreateScreen(model: CaModel, back: () -> Unit) {
    var dir by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("") }
    var serverName by remember { mutableStateOf("localhost") }
    var days by remember { mutableStateOf("3650") }
    var passphrase by remember { mutableStateOf<String?>(null) }

    Text("Create a new CA", style = MaterialTheme.typography.headlineSmall)
    Spacer(Modifier.height(8.dp))
    Text(
        "The folder must hold no CA yet. The CA gets CA_root and the server's TLS certificate; its keys open with " +
            "the passphrase, which is asked for every time the CA is opened.",
        style = MaterialTheme.typography.bodySmall,
    )
    Spacer(Modifier.height(16.dp))
    FolderField("CA folder", dir) { dir = it }
    Spacer(Modifier.height(8.dp))
    Row {
        OutlinedTextField(name, { name = it }, Modifier.weight(2f), label = { Text("CA name") }, singleLine = true)
        Spacer(Modifier.width(8.dp))
        OutlinedTextField(
            serverName, { serverName = it }, Modifier.weight(2f), label = { Text("Server DNS name") }, singleLine = true,
        )
        Spacer(Modifier.width(8.dp))
        OutlinedTextField(days, { days = it }, Modifier.weight(1f), label = { Text("Validity, days") }, singleLine = true)
    }
    Spacer(Modifier.height(8.dp))
    NewPassphrase { passphrase = it }
    Spacer(Modifier.height(16.dp))
    Row {
        val d = days.toIntOrNull()?.takeIf { it > 0 }
        val p = passphrase
        Button(
            enabled = dir.isNotBlank() && name.isNotBlank() && serverName.isNotBlank() && d != null && p != null &&
                !model.busy,
            onClick = { if (d != null && p != null) model.create(File(dir), p, name, serverName, d) },
        ) { Text("Create") }
        Spacer(Modifier.width(8.dp))
        TextButton(enabled = !model.busy, onClick = back) { Text("Back") }
    }
}

@Composable
private fun OpenScreen(model: CaModel, back: () -> Unit) {
    var dir by remember { mutableStateOf("") }
    var passphrase by remember { mutableStateOf("") }

    Text("Open an existing CA", style = MaterialTheme.typography.headlineSmall)
    Spacer(Modifier.height(8.dp))
    Text("A CA folder, or a backup of one, opens with the CA's passphrase.", style = MaterialTheme.typography.bodySmall)
    Spacer(Modifier.height(16.dp))
    FolderField("CA folder", dir) { dir = it }
    Spacer(Modifier.height(8.dp))
    PassphraseField("Passphrase", passphrase, Modifier.fillMaxWidth()) { passphrase = it }
    Spacer(Modifier.height(16.dp))
    Row {
        Button(enabled = dir.isNotBlank() && !model.busy, onClick = { model.open(File(dir), passphrase) }) { Text("Open") }
        Spacer(Modifier.width(8.dp))
        TextButton(enabled = !model.busy, onClick = back) { Text("Back") }
    }
}

@Composable
private fun ColumnScope.Workspace(model: CaModel) {
    var tab by remember { mutableStateOf(0) }
    var enrolling by remember { mutableStateOf(false) }
    val info = model.info
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(info?.subject ?: "", style = MaterialTheme.typography.titleMedium)
            if (info != null) {
                Text("valid ${date(info.notBefore)} to ${date(info.notAfter)}", style = MaterialTheme.typography.bodySmall)
            }
        }
        TextButton(enabled = !model.busy, onClick = { model.close() }) { Text("Close") }
    }
    Spacer(Modifier.height(8.dp))
    if (enrolling) {
        EnrollScreen(model) { enrolling = false }
        return
    }
    TabRow(selectedTabIndex = tab) {
        listOf("Users", "Revocation", "Server").forEachIndexed { i, title ->
            Tab(selected = tab == i, onClick = { tab = i }, text = { Text(title) })
        }
    }
    Spacer(Modifier.height(16.dp))
    when (tab) {
        0 -> UsersScreen(model) { enrolling = true }
        1 -> RevocationScreen(model)
        else -> ServerScreen(model)
    }
}

/** 5.3.2 for a new user: the identity file, then the upload of its pair. */
@Composable
private fun EnrollScreen(model: CaModel, back: () -> Unit) {
    var displayName by remember { mutableStateOf("") }
    var days by remember { mutableStateOf("730") }
    var passphrase by remember { mutableStateOf<String?>(null) }

    Text("Enroll a new user", style = MaterialTheme.typography.titleMedium)
    Spacer(Modifier.height(8.dp))
    if (model.server == null) {
        Text("Connect to the server first, on the Server tab.", color = MaterialTheme.colorScheme.error)
        Spacer(Modifier.height(8.dp))
    }
    Row {
        OutlinedTextField(
            displayName, { displayName = it }, Modifier.weight(2f), label = { Text("Display name") }, singleLine = true,
        )
        Spacer(Modifier.width(8.dp))
        OutlinedTextField(days, { days = it }, Modifier.weight(1f), label = { Text("Validity, days") }, singleLine = true)
    }
    Spacer(Modifier.height(8.dp))
    NewPassphrase { passphrase = it }
    Text(
        "The user types this passphrase to open the identity; agree on it in person, apart from the file. " +
            "The pair is uploaded to the server right after the file is written.",
        style = MaterialTheme.typography.bodySmall,
    )
    Spacer(Modifier.height(16.dp))
    Row {
        val d = days.toIntOrNull()?.takeIf { it > 0 }
        val p = passphrase
        Button(
            enabled = displayName.isNotBlank() && d != null && p != null && model.server != null && !model.busy,
            onClick = {
                if (d != null && p != null) {
                    chooseIdentityFile("Save the identity file", save = true)?.let {
                        model.enroll(it, p, displayName.trim(), d, back)
                    }
                }
            },
        ) { Text("Enroll…") }
        Spacer(Modifier.width(8.dp))
        TextButton(enabled = !model.busy, onClick = back) { Text("Back") }
    }
}

@Composable
private fun ColumnScope.UsersScreen(model: CaModel, enroll: () -> Unit) {
    Row {
        Button(enabled = !model.busy, onClick = enroll) { Text("Enroll a new user…") }
        Spacer(Modifier.width(8.dp))
        OutlinedButton(
            enabled = !model.busy && model.server != null,
            onClick = { chooseIdentityFile("Identity file to list on the server", save = false)?.let { model.uploadPair(it) } },
        ) { Text("Upload an existing identity file…") }
    }
    model.lastEnrolment?.let { e ->
        Spacer(Modifier.height(12.dp))
        Card {
            Column(Modifier.padding(12.dp)) {
                Text("Enrolled ${e.displayName}", style = MaterialTheme.typography.titleSmall)
                SelectionContainer { Text("UserID ${e.userId}") }
                Text("Identity file ${e.file.absolutePath}")
                Text(
                    e.uploadError?.let { "Upload failed: $it" } ?: "Listed on the server",
                    color = if (e.uploadError == null) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                )
                Spacer(Modifier.height(8.dp))
                Row {
                    if (e.uploadError != null) {
                        Button(enabled = !model.busy && model.server != null, onClick = { model.uploadPair(e.file) }) {
                            Text("Upload again")
                        }
                        Spacer(Modifier.width(8.dp))
                    }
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
    model.pendingCrl?.let {
        Text(
            "CRL $it is signed but not applied by the server yet; until it is, the revoked users stay listed.",
            color = MaterialTheme.colorScheme.error,
        )
    }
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
        Button(enabled = model.lastCrl != null && model.server != null && !model.busy, onClick = { model.uploadCrl() }) {
            Text("Upload CRL")
        }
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
}
