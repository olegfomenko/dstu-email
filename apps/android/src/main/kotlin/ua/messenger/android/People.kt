package ua.messenger.android

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp
import ua.messenger.protocol.certificateInfo

/** Contacts by UserID; tapping one starts a message to them. */
@Composable
fun ContactsTab(model: UserModel, add: () -> Unit, write: (String) -> Unit) {
    var removing by remember { mutableStateOf<Contact?>(null) }
    Column(Modifier.fillMaxSize()) {
        Row(Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 10.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("Contacts", Modifier.weight(1f), style = MaterialTheme.typography.titleLarge)
            RoundButton(Glyph.PLUS, "Add a contact", filled = true, onClick = add)
        }
        Box(Modifier.padding(horizontal = 16.dp)) { ErrorBanner(model) }
        removing?.let { c ->
            Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Banner("Remove ${c.displayName} from your contacts?", Tone.ATTENTION)
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Destructive("Remove", modifier = Modifier.weight(1f)) { model.removeContact(c.userId); removing = null }
                    Secondary("Keep", modifier = Modifier.weight(1f)) { removing = null }
                }
            }
        }
        Box(Modifier.fillMaxWidth().height(1.dp).background(C.divider))
        if (model.contacts.isEmpty()) {
            Text("No contacts yet. Add a colleague by their UserID.", Modifier.padding(32.dp), color = C.ink2, style = MaterialTheme.typography.bodyMedium)
        }
        LazyColumn(Modifier.fillMaxSize()) {
            items(model.contacts, key = { it.userId }) { c ->
                Row(
                    Modifier.fillMaxWidth().clickable { write(c.userId) }.padding(start = 16.dp, top = 6.dp, bottom = 6.dp, end = 4.dp),
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Avatar(c.displayName)
                    Column(Modifier.weight(1f)) {
                        Text(c.displayName, style = MaterialTheme.typography.labelLarge)
                        Text(shortId(c.userId), style = MONO.copy(color = C.ink2, fontSize = MaterialTheme.typography.labelMedium.fontSize))
                    }
                    RoundButton(Glyph.CLOSE, "Remove ${c.displayName}") { removing = c }
                }
                Box(Modifier.fillMaxWidth().height(1.dp).background(C.divider))
            }
        }
    }
}

/** A colleague added by UserID, once the server lists a valid pair for it. */
@Composable
fun AddContactScreen(model: UserModel, back: () -> Unit) {
    var userId by remember { mutableStateOf("") }
    BackHandler(enabled = !model.busy, onBack = back)
    val id = userId.filter { !it.isWhitespace() }
    Screen(
        top = {
            RoundButton(Glyph.BACK, "Back", enabled = !model.busy, onClick = back)
            TopTitle("Add a contact")
        },
        bottom = { Primary("Add", enabled = id.length == 52, busy = model.busy) { model.addContact(id, back) } },
    ) {
        ErrorBanner(model)
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Field("UserID", id, mono = true, grouped = true, lines = 2) { userId = it.filter { c -> c.isLetterOrDigit() }.lowercase() }
            Hint("Paste a colleague’s UserID, with or without spaces. Their name comes from their certificate.")
        }
    }
}

/** The identity: UserID to share, where the keys are, the server and CA; Close. */
@Composable
fun MeTab(model: UserModel) {
    val s = model.service ?: return
    val clipboard = LocalClipboardManager.current
    val cert = remember(s) { certificateInfo(s.profile.certSig.hexToByteArray()) }
    val ca = remember(s) { certificateInfo(s.profile.caRoot.hexToByteArray()).subject.removePrefix("CN=") }
    Column(Modifier.fillMaxSize().background(C.window).verticalScroll(rememberScrollState()).padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Text("Me", Modifier.padding(top = 8.dp), style = MaterialTheme.typography.titleLarge)
        ErrorBanner(model)
        Card(gap = 14.dp) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Avatar(s.displayName, 48.dp)
                Text(s.displayName, style = MaterialTheme.typography.titleMedium)
            }
            Item("UserID", grouped(s.profile.userId), mono = true)
            Secondary("Copy my UserID", icon = Glyph.COPY) {
                clipboard.setText(AnnotatedString(s.profile.userId))
                model.message = "UserID copied"
            }
        }
        Card(gap = 4.dp) {
            FactRow("Keys") { Text(s.token?.let { "On token · $it" } ?: "On this phone", color = C.ink2, style = MaterialTheme.typography.bodyMedium) }
            if (s.token != null) FactRow("Token") { Chip("Connected · USB", Tone.GOOD) }
            FactRow("Valid until") { Text(day(cert.notAfter.toLong()), color = C.ink2, style = MaterialTheme.typography.bodyMedium) }
            FactRow("Server") { Text(s.profile.server.host, style = MONO.copy(color = C.ink2)) }
            FactRow("CA") { Text(ca, color = C.ink2, style = MaterialTheme.typography.bodyMedium) }
        }
        Secondary("Lock") { model.lock() }
        Destructive("Close identity", enabled = !model.busy) { model.close() }
        Box(Modifier.height(8.dp))
    }
}
