package ua.messenger.user

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import java.io.File
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import javax.swing.JFileChooser
import kotlinx.coroutines.delay

private val DATE: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneId.systemDefault())

/** A file chooser; `name`, a bare file name, is suggested in the chooser's current folder. */
private fun chooseFile(title: String, save: Boolean, name: String? = null): File? {
    val chooser = JFileChooser().apply {
        dialogTitle = title
        name?.let { selectedFile = File(currentDirectory, File(it).name) }
    }
    val result = if (save) chooser.showSaveDialog(null) else chooser.showOpenDialog(null)
    return if (result == JFileChooser.APPROVE_OPTION) chooser.selectedFile else null
}

private fun chooseDirectory(title: String): File? {
    val chooser = JFileChooser().apply {
        dialogTitle = title
        fileSelectionMode = JFileChooser.DIRECTORIES_ONLY
    }
    return if (chooser.showOpenDialog(null) == JFileChooser.APPROVE_OPTION) chooser.selectedFile else null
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

/** The screens before an identity is open. */
private enum class Start { CHOOSE, IMPORT, OPEN }

@Composable
fun App() {
    val scope = rememberCoroutineScope()
    val model = remember { UserModel(scope) }
    var start by remember { mutableStateOf(Start.CHOOSE) }
    // after Close, the choice of import or open again
    LaunchedEffect(model.service == null) { if (model.service == null) start = Start.CHOOSE }
    MaterialTheme {
        Surface(Modifier.fillMaxSize()) {
            Column(Modifier.fillMaxSize().padding(16.dp)) {
                if (model.service != null) {
                    Workspace(model)
                } else {
                    when (start) {
                        Start.CHOOSE -> ChooseScreen { start = it }
                        Start.IMPORT -> ImportScreen(model) { start = Start.CHOOSE }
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

/** A masked passphrase field. */
@Composable
private fun PassphraseField(value: String, modifier: Modifier = Modifier, onChange: (String) -> Unit) {
    OutlinedTextField(
        value, onChange, modifier, label = { Text("Passphrase") }, singleLine = true,
        visualTransformation = PasswordVisualTransformation(),
    )
}

@Composable
private fun ChooseScreen(go: (Start) -> Unit) {
    Text("UA Messenger", style = MaterialTheme.typography.headlineSmall)
    Spacer(Modifier.height(16.dp))
    Row {
        Button(onClick = { go(Start.IMPORT) }) { Text("Import a new identity") }
        Spacer(Modifier.width(8.dp))
        OutlinedButton(onClick = { go(Start.OPEN) }) { Text("Open an existing identity") }
    }
}

@Composable
private fun ImportScreen(model: UserModel, back: () -> Unit) {
    var file by remember { mutableStateOf<File?>(null) }
    var dir by remember { mutableStateOf("") }
    var passphrase by remember { mutableStateOf("") }

    Text("Import a new identity", style = MaterialTheme.typography.headlineSmall)
    Spacer(Modifier.height(8.dp))
    Text(
        "The identity file (.$IDENTITY_EXTENSION) and its passphrase come from the CA. The identity, its contacts " +
            "and mail are kept in the folder you choose, which must hold no identity yet; the passphrase is asked " +
            "for every time the identity is opened.",
        style = MaterialTheme.typography.bodySmall,
    )
    Spacer(Modifier.height(16.dp))
    OutlinedButton(onClick = { chooseFile("Identity file (.$IDENTITY_EXTENSION)", save = false)?.let { file = it } }) {
        Text(file?.name ?: "Choose identity file…")
    }
    Spacer(Modifier.height(8.dp))
    FolderField("Identity folder", dir) { dir = it }
    Spacer(Modifier.height(8.dp))
    PassphraseField(passphrase, Modifier.fillMaxWidth()) { passphrase = it }
    Spacer(Modifier.height(16.dp))
    Row {
        Button(
            enabled = file != null && dir.isNotBlank() && !model.busy,
            onClick = { file?.let { model.importIdentity(it, File(dir), passphrase) } },
        ) { Text("Import") }
        Spacer(Modifier.width(8.dp))
        TextButton(enabled = !model.busy, onClick = back) { Text("Back") }
    }
}

@Composable
private fun OpenScreen(model: UserModel, back: () -> Unit) {
    var dir by remember { mutableStateOf("") }
    var passphrase by remember { mutableStateOf("") }

    Text("Open an existing identity", style = MaterialTheme.typography.headlineSmall)
    Spacer(Modifier.height(8.dp))
    Text("An identity folder opens with the identity's passphrase.", style = MaterialTheme.typography.bodySmall)
    Spacer(Modifier.height(16.dp))
    FolderField("Identity folder", dir) { dir = it }
    Spacer(Modifier.height(8.dp))
    PassphraseField(passphrase, Modifier.fillMaxWidth()) { passphrase = it }
    Spacer(Modifier.height(16.dp))
    Row {
        Button(enabled = dir.isNotBlank() && !model.busy, onClick = { model.open(File(dir), passphrase) }) { Text("Open") }
        Spacer(Modifier.width(8.dp))
        TextButton(enabled = !model.busy, onClick = back) { Text("Back") }
    }
}

@Composable
private fun ColumnScope.Workspace(model: UserModel) {
    val service = model.service ?: return
    var tab by remember { mutableStateOf(0) }
    var addingContact by remember { mutableStateOf(false) }
    val clipboard = LocalClipboardManager.current
    LaunchedEffect(service) {
        while (true) {
            model.sync()
            delay(30_000)
        }
    }
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(service.displayName, style = MaterialTheme.typography.titleMedium)
            SelectionContainer { Text(service.profile.userId, style = MaterialTheme.typography.bodySmall) }
        }
        TextButton(onClick = { clipboard.setText(AnnotatedString(service.profile.userId)) }) { Text("Copy my UserID") }
        TextButton(enabled = !model.syncing, onClick = { model.sync() }) { Text("Check mail") }
        TextButton(enabled = !model.busy, onClick = { model.close() }) { Text("Close") }
    }
    Spacer(Modifier.height(8.dp))
    if (addingContact) {
        AddContactScreen(model) { addingContact = false }
        return
    }
    TabRow(selectedTabIndex = tab) {
        listOf("Inbox", "Sent", "New message", "Contacts").forEachIndexed { i, title ->
            Tab(selected = tab == i, onClick = { tab = i }, text = { Text(title) })
        }
    }
    Spacer(Modifier.height(12.dp))
    val me = service.profile.userId
    when (tab) {
        0 -> Mailbox(model, model.messages.filter { it.from != me })
        1 -> Mailbox(model, model.messages.filter { it.from == me })
        2 -> Compose(model, addContact = { addingContact = true }) { tab = 1 }
        else -> Contacts(model) { addingContact = true }
    }
}

/** A name for a UserID: the contact's, else the text itself. */
private fun UserModel.nameOf(userId: String) = contacts.find { it.userId == userId }?.displayName ?: userId

@Composable
private fun ColumnScope.Mailbox(model: UserModel, list: List<StoredMessage>) {
    var selected by remember { mutableStateOf<String?>(null) }
    Row(Modifier.fillMaxWidth().weight(1f)) {
        LazyColumn(Modifier.weight(1f).fillMaxHeight()) {
            items(list, key = { it.id }) { m ->
                Column(Modifier.fillMaxWidth().clickable { selected = m.id }.padding(vertical = 6.dp)) {
                    Text(m.subject.ifBlank { "(no subject)" }, style = MaterialTheme.typography.titleSmall)
                    Text("${m.fromName} · ${DATE.format(Instant.ofEpochSecond(m.date))}", style = MaterialTheme.typography.bodySmall)
                }
                HorizontalDivider()
            }
        }
        Spacer(Modifier.width(16.dp))
        Column(Modifier.weight(2f).fillMaxHeight().verticalScroll(rememberScrollState())) {
            val m = list.find { it.id == selected } ?: return@Column Text("No message selected")
            Text(m.subject.ifBlank { "(no subject)" }, style = MaterialTheme.typography.titleMedium)
            Text("From ${m.fromName} (${m.from})", style = MaterialTheme.typography.bodySmall)
            Text("To ${m.to.joinToString { model.nameOf(it) }}", style = MaterialTheme.typography.bodySmall)
            Text(DATE.format(Instant.ofEpochSecond(m.date)), style = MaterialTheme.typography.bodySmall)
            Spacer(Modifier.height(12.dp))
            SelectionContainer { Text(m.body) }
            m.attachments.forEach { a ->
                Spacer(Modifier.height(8.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("${a.name} (${a.size} bytes)", Modifier.weight(1f))
                    OutlinedButton(
                        enabled = !model.busy,
                        onClick = { chooseFile("Save attachment", save = true, a.file)?.let { model.saveAttachment(m, a, it) } },
                    ) {
                        Text("Save…")
                    }
                }
            }
        }
    }
}

/** A new message to contacts; the sender gets it in Sent. The draft outlives tab switches. */
@Composable
private fun ColumnScope.Compose(model: UserModel, addContact: () -> Unit, onSent: () -> Unit) {
    val draft = model.draft
    val to = draft.to
    val files = draft.files

    if (model.contacts.isEmpty()) {
        Text("Messages go to contacts; add one first.")
        Spacer(Modifier.height(8.dp))
        Button(onClick = addContact) { Text("Add a contact…") }
        return
    }
    Text("To", style = MaterialTheme.typography.titleSmall)
    model.contacts.forEach { c ->
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(checked = c.userId in to, onCheckedChange = { on -> if (on) to.add(c.userId) else to.remove(c.userId) })
            Text(c.displayName)
        }
    }
    OutlinedTextField(draft.subject, { draft.subject = it }, Modifier.fillMaxWidth(), label = { Text("Subject") }, singleLine = true)
    Spacer(Modifier.height(8.dp))
    OutlinedTextField(draft.body, { draft.body = it }, Modifier.fillMaxWidth().weight(1f), label = { Text("Message") })
    files.forEach { f ->
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(f.name, Modifier.weight(1f))
            TextButton(onClick = { files.remove(f) }) { Text("Remove") }
        }
    }
    Spacer(Modifier.height(8.dp))
    Row {
        OutlinedButton(onClick = { chooseFile("Attach a file", save = false)?.let { files.add(it) } }) { Text("Attach…") }
        Spacer(Modifier.width(8.dp))
        Button(enabled = to.isNotEmpty() && !model.busy, onClick = { model.send(onSent) }) { Text("Send") }
    }
}

@Composable
private fun ColumnScope.Contacts(model: UserModel, add: () -> Unit) {
    Button(enabled = !model.busy, onClick = add) { Text("Add a contact…") }
    Spacer(Modifier.height(8.dp))
    LazyColumn(Modifier.fillMaxWidth().weight(1f)) {
        items(model.contacts, key = { it.userId }) { c ->
            Row(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(c.displayName)
                    SelectionContainer { Text(c.userId, style = MaterialTheme.typography.bodySmall) }
                }
                TextButton(enabled = !model.busy, onClick = { model.removeContact(c.userId) }) { Text("Remove") }
            }
            HorizontalDivider()
        }
    }
}

/** A new contact, by the UserID they share; the directory must list them. */
@Composable
private fun AddContactScreen(model: UserModel, back: () -> Unit) {
    var userId by remember { mutableStateOf("") }
    Text("Add a contact", style = MaterialTheme.typography.titleMedium)
    Spacer(Modifier.height(8.dp))
    Text(
        "Ask the contact for their UserID (\"Copy my UserID\" in their app). Their certificates are looked up on " +
            "the server and checked against the CA.",
        style = MaterialTheme.typography.bodySmall,
    )
    Spacer(Modifier.height(8.dp))
    OutlinedTextField(userId, { userId = it }, Modifier.fillMaxWidth(), label = { Text("UserID") }, singleLine = true)
    Spacer(Modifier.height(16.dp))
    Row {
        Button(enabled = userId.isNotBlank() && !model.busy, onClick = { model.addContact(userId, back) }) { Text("Add") }
        Spacer(Modifier.width(8.dp))
        TextButton(enabled = !model.busy, onClick = back) { Text("Back") }
    }
}
