package ua.messenger.user

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp
import java.io.File
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import kotlinx.coroutines.delay
import ua.messenger.protocol.userIdFromText

private val ZONE: ZoneId = ZoneId.systemDefault()
private val FULL: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZONE)
private val TIME: DateTimeFormatter = DateTimeFormatter.ofPattern("HH:mm").withZone(ZONE)
private val DAY: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZONE)

/** The time for a message today, else its date. */
fun short(seconds: Long): String {
    val t = Instant.ofEpochSecond(seconds)
    return if (t.atZone(ZONE).toLocalDate() == LocalDate.now(ZONE)) TIME.format(t) else DAY.format(t)
}

/** A moment, in the user's time zone. */
fun dateTime(seconds: Long): String = FULL.format(Instant.ofEpochSecond(seconds))

/** Runs `action` every `ms` while shown and `key` stays, the first time at once with `atOnce`. */
@Composable
fun Repeat(key: Any?, ms: Long, atOnce: Boolean = false, action: () -> Unit) {
    LaunchedEffect(key) {
        if (atOnce) action()
        while (true) {
            delay(ms)
            action()
        }
    }
}

/** The screens before an identity is open. */
private enum class Start { CHOOSE, NEW, OPEN }

@Composable
fun App() {
    val scope = rememberCoroutineScope()
    val model = remember { UserModel(scope) }
    DisposableEffect(model) { onDispose { model.dispose() } }
    var start by remember { mutableStateOf(Start.CHOOSE) }
    // after Close, the choice of a new identity or open again
    val closed = model.service == null && model.enrolment == null
    LaunchedEffect(closed) { if (closed) start = Start.CHOOSE }
    val message = model.message
    LaunchedEffect(message) {
        if (message != null && !isError(message)) {
            delay(5_000)
            if (model.message == message) model.message = null
        }
    }
    AppTheme {
        // any key or pointer input keeps the identity from locking (5.5.3)
        val input = Modifier.onPreviewKeyEvent { model.touched(); false }.pointerInput(model) {
            awaitPointerEventScope {
                while (true) {
                    awaitPointerEvent(PointerEventPass.Initial)
                    model.touched()
                }
            }
        }
        Box(Modifier.fillMaxSize().background(C.window).then(input)) {
            Column(Modifier.fillMaxSize()) {
                val locked = model.locked
                when {
                    model.service != null -> Workspace(model)
                    model.enrolment != null -> WaitingScreen(model)
                    locked != null -> UnlockScreen(model, locked) { model.locked = null }
                    model.ended != null -> EndedScreen(model, again = { start = Start.NEW }, close = { start = Start.CHOOSE })
                    else -> when (start) {
                        Start.CHOOSE -> ChooseScreen(model) { start = it }
                        Start.NEW -> NewIdentityScreen(model) { start = Start.CHOOSE }
                        Start.OPEN -> OpenScreen(model) { start = Start.CHOOSE }
                    }
                }
            }
            if (message != null && !isError(message)) {
                Toast(message, Modifier.align(Alignment.BottomEnd).padding(16.dp)) { model.message = null }
            }
        }
    }
}

/** An error from the model, at the top of the content until dismissed. */
@Composable
fun ErrorBanner(model: UserModel) {
    model.message?.takeIf { isError(it) }?.let { Banner(it, Tone.BAD, onDismiss = { model.message = null }) }
}

@Composable
fun NoIdentityPill() =
    Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.CenterEnd) { Chip("No identity open", Tone.NEUTRAL) }

/** The page under a top bar: a scrolling column of at most 560 dp. */
@Composable
fun Body(content: @Composable ColumnScope.() -> Unit) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 48.dp, vertical = 40.dp)) {
        Column(Modifier.widthIn(max = 560.dp), verticalArrangement = Arrangement.spacedBy(20.dp), content = content)
    }
}

/** A centred form under a top bar with a way back. */
@Composable
fun FormScreen(model: UserModel, title: String, back: () -> Unit, content: @Composable ColumnScope.() -> Unit) {
    TopBar {
        Breadcrumb("Back", title) { if (!model.busy) back() }
        NoIdentityPill()
    }
    Body {
        Text(title, style = MaterialTheme.typography.headlineSmall)
        ErrorBanner(model)
        content()
    }
}

/** The top bar of an identity: "UA Messenger / name", then `content` at the right. */
@Composable
fun IdentityBar(name: String, content: @Composable RowScope.() -> Unit) {
    TopBar {
        Breadcrumb(null, "UA Messenger")
        Text("/", color = C.border)
        Text(name, Modifier.weight(1f), style = MaterialTheme.typography.labelLarge)
        content()
    }
}

@Composable
private fun ChooseScreen(model: UserModel, go: (Start) -> Unit) {
    TopBar {
        Text("UA Messenger", style = MaterialTheme.typography.labelLarge)
        NoIdentityPill()
    }
    Box(Modifier.fillMaxSize().padding(40.dp), contentAlignment = Alignment.Center) {
        Column(Modifier.width(560.dp), verticalArrangement = Arrangement.spacedBy(24.dp)) {
            Text("UA Messenger", style = MaterialTheme.typography.headlineSmall)
            Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                ChoiceCard("Open identity", Glyph.FOLDER, primary = false, Modifier.weight(1f)) { go(Start.OPEN) }
                ChoiceCard("New identity", Glyph.PLUS, primary = true, Modifier.weight(1f)) { go(Start.NEW) }
            }
        }
    }
}

@Composable
private fun OpenScreen(model: UserModel, back: () -> Unit) {
    var dir by remember { mutableStateOf("") }
    var secret by remember { mutableStateOf("") }
    val folder = dir.takeIf { it.isNotBlank() }?.let { File(it) }
    val serial = remember(dir) { folder?.let { tokenSerial(it) } }
    val pending = remember(dir) { folder?.let { isPending(it) } == true }
    val inFile = remember(dir) { folder?.let { File(it, KEYS_FILE).exists() } == true }

    FormScreen(model, "Open identity", back) {
        FolderField("Identity folder", dir) { dir = it }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (pending) Chip("Enrolment pending", Tone.ATTENTION)
            if (serial != null || inFile) KeysTag(serial)
        }
        // a token takes 4 to 64 characters, and each PIN it refuses costs an attempt
        val ready = if (serial != null) {
            val token = TokenStatus(model)
            PinField(secret) { secret = it }
            token != null && secret.length in 4..64
        } else {
            Field("Passphrase", secret, password = true) { secret = it }
            folder != null
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Primary("Open", enabled = ready, busy = model.busy) { folder?.let { model.open(it, secret) } }
            Quiet("Cancel", enabled = !model.busy, onClick = back)
        }
    }
}

/** The `locked` identity, opened again with its passphrase or PIN (5.5.3). */
@Composable
private fun UnlockScreen(model: UserModel, locked: Locked, back: () -> Unit) {
    var secret by remember(locked) { mutableStateOf("") }
    val serial = remember(locked) { tokenSerial(locked.dir) }
    IdentityBar(locked.name) { Chip("Locked", Tone.NEUTRAL) }
    Body {
        Text("Unlock identity", style = MaterialTheme.typography.headlineSmall)
        Notice(locked.why, Glyph.LOCK)
        ErrorBanner(model)
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            ReadOnlyField("Identity folder", locked.dir.path)
            KeysTag(serial)
        }
        val ready = if (serial != null) {
            val token = TokenStatus(model)
            PinField(secret, help = false) { secret = it }
            token != null && secret.length in 4..64
        } else {
            Field("Passphrase", secret, Modifier.width(300.dp), password = true) { secret = it }
            secret.isNotEmpty()
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Primary("Open", enabled = ready, busy = model.busy) { model.open(locked.dir, secret) }
            Quiet("Cancel", enabled = !model.busy, onClick = back)
        }
    }
}

private enum class Section { INBOX, SENT, COMPOSE, CONTACTS }

@Composable
private fun Workspace(model: UserModel) {
    val service = model.service ?: return
    var section by remember { mutableStateOf(Section.INBOX) }
    // the add-contact sheet, open with the UserID it starts from ("" for none)
    var addingContact by remember { mutableStateOf<String?>(null) }
    var choosing by remember { mutableStateOf(false) }
    val clipboard = LocalClipboardManager.current
    Repeat(service, 30_000, atOnce = true) { model.sync() }
    if (service.token != null) Repeat(service, 2_000) { model.checkToken() }
    Repeat(service, 5_000) { model.checkIdle() }
    val me = service.profile.userId
    val inbox = model.messages.filter { it.from != me }
    val sent = model.messages.filter { it.from == me }

    Box(Modifier.fillMaxSize()) {
        Column(Modifier.fillMaxSize()) {
            IdentityBar(service.displayName) {
                Hint(
                    when {
                        model.syncing -> "Checking mail…"
                        else -> model.checkedAt?.let { "Mail checked ${short(it)} · every 30 s" } ?: "Mail is checked every 30 s"
                    },
                )
                Secondary("Check mail", enabled = !model.syncing, icon = Glyph.REFRESH) { model.sync() }
                Secondary("Lock") { model.lock() }
                Destructive("Close", enabled = !model.busy) { model.close() }
            }
            Row(Modifier.fillMaxSize()) {
                Sidebar {
                    Text(service.displayName, Modifier.padding(horizontal = 12.dp), style = MaterialTheme.typography.titleMedium)
                    SelectionContainer(Modifier.padding(horizontal = 12.dp)) { Text(grouped(me), color = C.ink2, style = MONO) }
                    Box(Modifier.padding(horizontal = 12.dp)) {
                        KeysTag(service.token)
                    }
                    Quiet("Copy my UserID", icon = Glyph.COPY) { clipboard.setText(AnnotatedString(me)) }
                    Spacer(Modifier.height(8.dp))
                    Primary("New message", modifier = Modifier.fillMaxWidth(), icon = Glyph.WRITE) { section = Section.COMPOSE }
                    Spacer(Modifier.height(8.dp))
                    NavItem("Inbox", Glyph.INBOX, inbox.count { !it.read }.takeIf { it > 0 }, section == Section.INBOX) { section = Section.INBOX }
                    NavItem("Sent", Glyph.SEND, null, section == Section.SENT) { section = Section.SENT }
                    NavItem("Contacts", Glyph.USERS, model.contacts.size, section == Section.CONTACTS) { section = Section.CONTACTS }
                    if (section != Section.COMPOSE && model.draft.started) {
                        Spacer(Modifier.height(8.dp))
                        NavItem("Draft in progress", Glyph.WRITE, null, false) { section = Section.COMPOSE }
                    }
                }
                Column(Modifier.weight(1f).fillMaxSize().padding(24.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    ErrorBanner(model)
                    when (section) {
                        Section.INBOX -> Mailbox(model, "Inbox", inbox, me) { section = Section.COMPOSE }
                        Section.SENT -> Mailbox(model, "Sent", sent, me) { section = Section.COMPOSE }
                        Section.COMPOSE -> Compose(model, choose = { choosing = true }) { section = Section.SENT }
                        Section.CONTACTS -> Contacts(model, add = { addingContact = "" }) { section = Section.COMPOSE }
                    }
                }
            }
        }
        if (choosing) RecipientsSheet(model, addContact = { addingContact = it }) { choosing = false }
        addingContact?.let { AddContactSheet(model, it) { addingContact = null } }
    }
}
