package ua.messenger.user

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.toMutableStateList
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import java.io.File
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import ua.messenger.protocol.TokenInfo
import ua.messenger.protocol.tokens
import ua.messenger.protocol.userIdFromText

private val ZONE: ZoneId = ZoneId.systemDefault()
private val FULL: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZONE)
private val TIME: DateTimeFormatter = DateTimeFormatter.ofPattern("HH:mm").withZone(ZONE)
private val DAY: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZONE)

/** The time for a message today, else its date. */
private fun short(seconds: Long): String {
    val t = Instant.ofEpochSecond(seconds)
    return if (t.atZone(ZONE).toLocalDate() == LocalDate.now(ZONE)) TIME.format(t) else DAY.format(t)
}

/** How long until the message goes, here and on the server (R7). */
private fun expiresIn(date: Long): String {
    val left = date + TTL_SECONDS - Instant.now().epochSecond
    return if (left >= 3600) "expires in ${left / 3600} h" else "expires in ${maxOf(1, left / 60)} min"
}

private fun size(bytes: Long): String = when {
    bytes < 1024 -> "$bytes B"
    bytes < 1024 * 1024 -> "${bytes / 1024} KB"
    else -> "%.1f MB".format(bytes / 1048576.0)
}

/** The screens before an identity is open. */
private enum class Start { CHOOSE, IMPORT_CHOICE, IMPORT, TOKEN, OPEN }

@Composable
fun App() {
    val scope = rememberCoroutineScope()
    val model = remember { UserModel(scope) }
    DisposableEffect(model) { onDispose { model.dispose() } }
    var start by remember { mutableStateOf(Start.CHOOSE) }
    // after Close, the choice of import or open again
    LaunchedEffect(model.service == null) { if (model.service == null) start = Start.CHOOSE }
    val message = model.message
    LaunchedEffect(message) {
        if (message != null && !isError(message)) {
            delay(5_000)
            if (model.message == message) model.message = null
        }
    }
    AppTheme {
        Box(Modifier.fillMaxSize().background(C.window)) {
            Column(Modifier.fillMaxSize()) {
                if (model.service != null) {
                    Workspace(model)
                } else {
                    when (start) {
                        Start.CHOOSE -> ChooseScreen(model) { start = it }
                        Start.IMPORT_CHOICE -> ImportChoiceScreen(model, go = { start = it }) { start = Start.CHOOSE }
                        Start.IMPORT -> ImportScreen(model) { start = Start.IMPORT_CHOICE }
                        Start.TOKEN -> TokenSetupScreen(model) { start = Start.IMPORT_CHOICE }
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
private fun ErrorBanner(model: UserModel) {
    model.message?.takeIf { isError(it) }?.let { Banner(it, Tone.BAD, onDismiss = { model.message = null }) }
}

@Composable
private fun NoIdentityPill() =
    Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.CenterEnd) { Chip("No identity open", Tone.NEUTRAL) }

/** A centred form under a top bar with a way back. */
@Composable
private fun FormScreen(model: UserModel, title: String, back: () -> Unit, content: @Composable ColumnScope.() -> Unit) {
    TopBar {
        Breadcrumb("Back", title) { if (!model.busy) back() }
        NoIdentityPill()
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 48.dp, vertical = 40.dp)) {
        Column(Modifier.widthIn(max = 560.dp), verticalArrangement = Arrangement.spacedBy(20.dp)) {
            Text(title, style = MaterialTheme.typography.headlineSmall)
            ErrorBanner(model)
            content()
        }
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
            if (model.tokenRemoved) {
                Banner(
                    "The token was removed, so the identity was closed. Plug it in and open it again.", Tone.NEUTRAL,
                    onDismiss = { model.tokenRemoved = false },
                )
            }
            Text("UA Messenger", style = MaterialTheme.typography.headlineSmall)
            Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                ChoiceCard("Import a new identity", Glyph.FILE, primary = true, Modifier.weight(1f)) {
                    model.tokenRemoved = false
                    go(Start.IMPORT_CHOICE)
                }
                ChoiceCard("Open an existing identity", Glyph.FOLDER, primary = false, Modifier.weight(1f)) { go(Start.OPEN) }
            }
        }
    }
}

@Composable
private fun ImportScreen(model: UserModel, back: () -> Unit) {
    var file by remember { mutableStateOf("") }
    var dir by remember { mutableStateOf("") }
    var passphrase by remember { mutableStateOf("") }

    FormScreen(model, "Import a new identity", back) {
        Hint(
            "The identity file (.$IDENTITY_EXTENSION) and its passphrase come from the CA. The identity, its contacts " +
                "and mail are kept in the folder you choose, which must hold no identity yet; the passphrase is asked " +
                "for every time the identity is opened.",
        )
        FolderField("Identity file (.$IDENTITY_EXTENSION)", file, folder = false) { file = it }
        FolderField("Identity folder", dir) { dir = it }
        Field("Passphrase", passphrase, password = true) { passphrase = it }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Primary("Import and open", enabled = file.isNotBlank() && dir.isNotBlank(), busy = model.busy) {
                model.importIdentity(File(file), File(dir), passphrase)
            }
            Quiet("Cancel", enabled = !model.busy, onClick = back)
        }
    }
}

@Composable
private fun OpenScreen(model: UserModel, back: () -> Unit) {
    var dir by remember { mutableStateOf("") }
    var secret by remember { mutableStateOf("") }
    val folder = dir.takeIf { it.isNotBlank() }?.let { File(it) }
    val serial = remember(dir) { folder?.let { tokenSerial(it) } }
    val inFile = remember(dir) { folder?.let { File(it, KEYS_FILE).exists() } == true }

    FormScreen(model, "Open an existing identity", back) {
        Hint("An identity folder opens with the identity's passphrase, or a token identity with the token's PIN.")
        FolderField("Identity folder", dir) { dir = it }
        when {
            serial != null -> Chip("On token · $serial", Tone.NEUTRAL)
            inFile -> Chip("In file", Tone.NEUTRAL)
        }
        if (serial != null) {
            val token = TokenStatus(model)
            PinField(secret) { secret = it }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                // a token takes 4 to 64 characters, and each PIN it refuses costs an attempt
                Primary("Open", enabled = token != null && secret.length in 4..64, busy = model.busy) {
                    folder?.let { model.openToken(it, secret) }
                }
                Quiet("Cancel", enabled = !model.busy, onClick = back)
            }
        } else {
            Field("Passphrase", secret, password = true) { secret = it }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Primary("Open", enabled = dir.isNotBlank(), busy = model.busy) { model.open(File(dir), secret) }
                Quiet("Cancel", enabled = !model.busy, onClick = back)
            }
        }
    }
}

/** The choice of where a new identity comes from: an identity file, or a token. */
@Composable
private fun ImportChoiceScreen(model: UserModel, go: (Start) -> Unit, back: () -> Unit) {
    FormScreen(model, "Import a new identity", back) {
        Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
            ChoiceCard("From an identity file…", Glyph.FILE, primary = false, Modifier.weight(1f)) { go(Start.IMPORT) }
            ChoiceCard("From a token…", Glyph.TOKEN, primary = false, Modifier.weight(1f)) { go(Start.TOKEN) }
        }
    }
}

/** The token PIN, with what to do when it is forgotten. */
@Composable
private fun PinField(pin: String, onChange: (String) -> Unit) {
    var forgot by remember { mutableStateOf(false) }
    Row(verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Field("Token PIN", pin, Modifier.width(300.dp), password = true, onChange = onChange)
        Quiet("Forgot the PIN?") { forgot = true }
    }
    if (forgot) {
        Banner("Contact your CA. Re-enrolment gives you a new UserID.", Tone.NEUTRAL, onDismiss = { forgot = false })
    }
}

/**
 * What is plugged in, as a banner, with the PIN warnings the token reports; the token when it is
 * the one DIAMOND 2000 an identity needs and its PIN is not locked.
 */
@Composable
private fun TokenStatus(model: UserModel): TokenInfo? {
    var found by remember { mutableStateOf<Result<List<TokenInfo>>?>(null) }
    // the library is free only while no identity in this app holds the token
    LaunchedEffect(Unit) {
        while (true) {
            if (!model.busy) found = runCatching { withContext(Dispatchers.IO) { synchronized(TOKEN_LOCK) { tokens(SISP11) } } }
            delay(1_500)
        }
    }
    val list = found?.getOrNull()
    val one = list?.singleOrNull()?.takeIf { it.model == "DIAMOND 2000" }
    when {
        model.busy -> Banner("Token in use: keep it plugged in.", Tone.NEUTRAL)
        found == null -> Hint("Looking for tokens…")
        list == null -> {
            val error = found?.exceptionOrNull()
            Banner(if (error is Exception) tokenMessage(error).replaceFirstChar { it.uppercase() } else "$error", Tone.ATTENTION)
        }
        list.isEmpty() -> Banner("No token plugged in. Plug in your DIAMOND 2000.", Tone.NEUTRAL)
        list.size > 1 -> Banner("${list.size} tokens plugged in. Leave only your token plugged in.", Tone.ATTENTION)
        one == null -> Banner("Not a DIAMOND 2000: found ${list[0].model}, serial ${list[0].serial}.", Tone.ATTENTION)
        one.pinLocked -> Banner("Token locked, serial ${one.serial}. Contact your CA. Re-enrolment gives you a new UserID.", Tone.BAD)
        else -> {
            Banner("Token ready · ${one.model} · serial ${one.serial} · label ${one.label}", Tone.GOOD)
            if (one.pinFinalTry) {
                Banner("Final try. The next wrong PIN locks the token, and then only the CA can help.", Tone.BAD)
            } else if (one.pinCountLow) {
                Banner("Few PIN attempts remain before the token locks.", Tone.ATTENTION)
            }
        }
    }
    return one?.takeIf { !it.pinLocked && !model.busy }
}

/** A new identity from the token plugged in and the handover file the CA gave with it. */
@Composable
private fun TokenSetupScreen(model: UserModel, back: () -> Unit) {
    var file by remember { mutableStateOf("") }
    var dir by remember { mutableStateOf("") }
    var pin by remember { mutableStateOf("") }

    FormScreen(model, "Set up from a token", back) {
        val token = TokenStatus(model)
        FolderField("Handover file (.$IDENTITY_EXTENSION)", file, folder = false) { file = it }
        FolderField("New identity folder", dir) { dir = it }
        PinField(pin) { pin = it }
        Hint("The handover file is needed only once. Messages and contacts are stored in the folder, not on the token.")
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Primary(
                "Set up and open",
                enabled = token != null && file.isNotBlank() && dir.isNotBlank() && pin.length in 4..64,
                busy = model.busy,
            ) { model.setUpToken(File(file), File(dir), pin) }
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
    LaunchedEffect(service) {
        while (true) {
            model.sync()
            delay(30_000)
        }
    }
    if (service.token != null) {
        LaunchedEffect(service) {
            while (true) {
                delay(2_000)
                model.checkToken()
            }
        }
    }
    val me = service.profile.userId
    val inbox = model.messages.filter { it.from != me }
    val sent = model.messages.filter { it.from == me }

    Box(Modifier.fillMaxSize()) {
        Column(Modifier.fillMaxSize()) {
            TopBar {
                Breadcrumb(null, "UA Messenger")
                Text("/", color = C.border)
                Text(service.displayName, Modifier.weight(1f), style = MaterialTheme.typography.labelLarge)
                Hint(
                    when {
                        model.syncing -> "Checking mail…"
                        else -> model.checkedAt?.let { "Mail checked ${short(it)} · every 30 s" } ?: "Mail is checked every 30 s"
                    },
                )
                Secondary("Check mail", enabled = !model.syncing, icon = Glyph.REFRESH) { model.sync() }
                Destructive("Close", enabled = !model.busy) { model.close() }
            }
            Row(Modifier.fillMaxSize()) {
                Sidebar {
                    Text(service.displayName, Modifier.padding(horizontal = 12.dp), style = MaterialTheme.typography.titleMedium)
                    SelectionContainer(Modifier.padding(horizontal = 12.dp)) { Text(grouped(me), color = C.ink2, style = MONO) }
                    Box(Modifier.padding(horizontal = 12.dp)) {
                        Chip(service.token?.let { "On token · $it" } ?: "In file", Tone.NEUTRAL)
                    }
                    Quiet("Copy my UserID", icon = Glyph.COPY) { clipboard.setText(AnnotatedString(me)) }
                    Spacer(Modifier.height(8.dp))
                    Primary("New message", modifier = Modifier.fillMaxWidth(), icon = Glyph.WRITE) { section = Section.COMPOSE }
                    Spacer(Modifier.height(8.dp))
                    NavItem("Inbox", Glyph.INBOX, inbox.count { !it.read }.takeIf { it > 0 }, section == Section.INBOX) { section = Section.INBOX }
                    NavItem("Sent", Glyph.SEND, null, section == Section.SENT) { section = Section.SENT }
                    NavItem("Contacts", Glyph.USERS, model.contacts.size, section == Section.CONTACTS) { section = Section.CONTACTS }
                    if (section != Section.COMPOSE && model.draft.let { it.to.isNotEmpty() || it.subject.isNotEmpty() || it.body.isNotEmpty() }) {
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

/** A name for a UserID: the contact's, else the grouped text. */
private fun UserModel.nameOf(userId: String) = contacts.find { it.userId == userId }?.displayName ?: grouped(userId)

/** The draft becomes a reply to `to`; "Re: " is added once. */
private fun UserModel.reply(m: StoredMessage, to: List<String>) {
    draft.clear()
    draft.to.addAll(to.distinct())
    draft.subject = if (m.subject.startsWith("Re:")) m.subject else "Re: ${m.subject}"
}

@Composable
private fun ColumnScope.Mailbox(model: UserModel, title: String, list: List<StoredMessage>, me: String, compose: () -> Unit) {
    var selected by remember(title) { mutableStateOf<String?>(null) }
    var search by remember(title) { mutableStateOf("") }
    val inbox = title == "Inbox"
    val q = search.trim().lowercase()
    val shown = list.sortedByDescending { it.date }.filter {
        q.isEmpty() || q in it.subject.lowercase() || q in it.body.lowercase() || q in it.fromName.lowercase()
    }
    Row(Modifier.fillMaxWidth().weight(1f), horizontalArrangement = Arrangement.spacedBy(16.dp)) {
        Column(Modifier.width(320.dp).fillMaxHeight(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(title, style = MaterialTheme.typography.headlineSmall)
                val unread = list.count { !it.read }
                Hint(if (inbox && unread > 0) "${list.size} · $unread unread" else "${list.size}")
            }
            Field("Search", search, placeholder = "Subject, text or sender") { search = it }
            Panel(Modifier.fillMaxWidth().weight(1f)) {
                if (shown.isEmpty()) {
                    Box(Modifier.padding(16.dp)) { Hint(if (list.isEmpty()) "No messages yet." else "No message matches.") }
                }
                LazyColumn(Modifier.fillMaxSize()) {
                    items(shown, key = { it.id }) { m ->
                        val who = if (inbox) m.fromName else "To " + m.to.filter { it != me }.joinToString { model.nameOf(it) }
                        Column(
                            Modifier.fillMaxWidth().background(if (m.id == selected) C.accentTint else C.surface)
                                .clickable {
                                    selected = m.id
                                    model.markRead(m)
                                }.padding(horizontal = 14.dp, vertical = 10.dp),
                            verticalArrangement = Arrangement.spacedBy(2.dp),
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                if (!m.read) Box(Modifier.size(8.dp).background(C.accent, CircleShape))
                                Text(
                                    who, Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis,
                                    style = MaterialTheme.typography.labelLarge.copy(fontWeight = if (m.read) FontWeight.Medium else FontWeight.SemiBold),
                                )
                                Hint(short(m.date))
                            }
                            Text(m.subject.ifBlank { "(no subject)" }, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                if (m.attachments.isNotEmpty()) GlyphIcon(Glyph.ATTACH, C.ink2, 12.dp)
                                Text(
                                    if (m.attachments.isNotEmpty()) "${m.attachments.size} attachment(s) · ${size(m.attachments.sumOf { it.size })}"
                                    else m.body.lineSequence().firstOrNull { it.isNotBlank() } ?: "",
                                    Modifier.weight(1f), color = C.ink2, style = MaterialTheme.typography.bodySmall,
                                    maxLines = 1, overflow = TextOverflow.Ellipsis,
                                )
                                Hint(expiresIn(m.date))
                            }
                        }
                        Box(Modifier.fillMaxWidth().height(1.dp).background(C.sidebar))
                    }
                }
            }
        }
        Panel(Modifier.weight(1f).fillMaxHeight()) {
            val m = shown.find { it.id == selected }
            if (m == null) {
                Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) { Hint("No message selected") }
                return@Panel
            }
            Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
                Text(m.subject.ifBlank { "(no subject)" }, style = MaterialTheme.typography.titleLarge)
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Avatar(if (inbox) m.fromName else service(model).displayName)
                    Column(Modifier.weight(1f)) {
                        if (inbox) {
                            Text(m.fromName, style = MaterialTheme.typography.labelLarge)
                            SelectionContainer { Text(grouped(m.from), color = C.ink2, style = MONO) }
                        } else {
                            Text("You", style = MaterialTheme.typography.labelLarge)
                        }
                        Hint("to " + m.to.joinToString { if (it == me) "you" else model.nameOf(it) })
                    }
                    Column(horizontalAlignment = Alignment.End) {
                        Hint(FULL.format(Instant.ofEpochSecond(m.date)))
                        Hint(expiresIn(m.date))
                    }
                }
                SelectionContainer { Text(m.body) }
                if (m.attachments.isNotEmpty()) {
                    SectionLabel("${m.attachments.size} attachment(s)")
                    m.attachments.forEach { a ->
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            GlyphIcon(Glyph.FILE, C.ink2)
                            Column(Modifier.weight(1f)) {
                                Text(a.name, style = MaterialTheme.typography.labelLarge)
                                Hint("${a.mediaType} · ${size(a.size)}")
                            }
                            Secondary("Save…", enabled = !model.busy, icon = Glyph.SAVE) {
                                choose("Save attachment", save = true, name = a.name)?.let { model.saveAttachment(m, a, it) }
                            }
                        }
                    }
                }
                if (inbox) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Secondary("Reply", icon = Glyph.REPLY) {
                            model.reply(m, listOf(m.from))
                            compose()
                        }
                        Quiet("Reply all") {
                            model.reply(m, (listOf(m.from) + m.to).filter { it != me })
                            compose()
                        }
                    }
                }
            }
        }
    }
}

private fun service(model: UserModel) = model.service ?: error("no identity open")

/** A new message to contacts; the sender gets it in Sent. The draft outlives section switches. */
@Composable
private fun ColumnScope.Compose(model: UserModel, choose: () -> Unit, onSent: () -> Unit) {
    val draft = model.draft
    val to = draft.to
    val files = draft.files

    Text("New message", style = MaterialTheme.typography.headlineSmall)
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Label("To")
        Row(verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            FlowRow(
                Modifier.weight(1f).heightIn(min = 28.dp),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                if (to.isEmpty()) Text("No recipients yet", Modifier.padding(top = 4.dp), color = C.disabled)
                to.forEach { id ->
                    Row(
                        Modifier.background(C.accentTint, CircleShape).padding(start = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(model.nameOf(id), color = C.accent, style = MaterialTheme.typography.labelMedium)
                        TextButton({ to.remove(id) }, Modifier.height(28.dp), enabled = !model.busy) {
                            GlyphIcon(Glyph.CLOSE, C.accent, 12.dp)
                        }
                    }
                }
            }
            Secondary("Choose recipients…", enabled = !model.busy, icon = Glyph.USERS, onClick = choose)
        }
    }
    Field("Subject", draft.subject) { draft.subject = it }
    Field("Message", draft.body, Modifier.fillMaxWidth().weight(1f), singleLine = false) { draft.body = it }
    files.forEach { f ->
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            GlyphIcon(Glyph.FILE, C.ink2)
            Text(f.name, Modifier.weight(1f), style = MaterialTheme.typography.labelLarge)
            Hint(size(f.length()))
            Quiet("Remove") { files.remove(f) }
        }
    }
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Secondary("Attach…", icon = Glyph.ATTACH) { choose("Attach a file")?.let { files.add(it) } }
        Quiet("Discard", enabled = !model.busy) { draft.clear() }
        Spacer(Modifier.weight(1f))
        Primary("Send", enabled = to.isNotEmpty(), busy = model.busy, icon = Glyph.SEND) { model.send(onSent) }
    }
}

@Composable
private fun ColumnScope.Contacts(model: UserModel, add: () -> Unit, compose: () -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text("Contacts", Modifier.weight(1f), style = MaterialTheme.typography.headlineSmall)
        Primary("Add a contact", enabled = !model.busy, icon = Glyph.PLUS, onClick = add)
    }
    Panel(Modifier.fillMaxWidth().weight(1f)) {
        if (model.contacts.isEmpty()) {
            Box(Modifier.padding(24.dp)) { Hint("No contacts yet. Ask a colleague for their UserID and add them.") }
        }
        LazyColumn(Modifier.fillMaxSize()) {
            items(model.contacts, key = { it.userId }) { c ->
                Row(
                    Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Avatar(c.displayName)
                    Column(Modifier.weight(1f)) {
                        Text(c.displayName, style = MaterialTheme.typography.labelLarge)
                        SelectionContainer { Text(grouped(c.userId), color = C.ink2, style = MONO) }
                    }
                    Secondary("Message", icon = Glyph.WRITE) {
                        if (c.userId !in model.draft.to) model.draft.to.add(c.userId)
                        compose()
                    }
                    Destructive("Remove", enabled = !model.busy) { model.removeContact(c.userId) }
                }
                Box(Modifier.fillMaxWidth().height(1.dp).background(C.sidebar))
            }
        }
    }
}

/** Recipients besides the sender at most: `OuterHeader.recipients` holds 64 (server API). */
private const val MAX_RECIPIENTS = 63

/**
 * The contacts a message goes to: a searchable checklist, opened with the draft's recipients
 * ticked; Cancel or Esc leaves the draft as it was, the primary button or Enter takes the ticks.
 */
@Composable
private fun RecipientsSheet(model: UserModel, addContact: (String) -> Unit, close: () -> Unit) {
    val to = model.draft.to
    val picked = remember { to.toMutableStateList() }
    var search by remember { mutableStateOf("") }
    val focus = remember { FocusRequester() }
    LaunchedEffect(Unit) { focus.requestFocus() }
    val query = search.filter { !it.isWhitespace() }.lowercase()
    val shown = model.contacts.sortedBy { it.displayName.lowercase() }.filter {
        query.isEmpty() || query in it.displayName.lowercase().filter { c -> !c.isWhitespace() } || query in it.userId
    }
    val full = picked.size >= MAX_RECIPIENTS
    val added = picked.count { it !in to }
    fun done() {
        // the draft keeps its order; new recipients follow it
        to.retainAll(picked)
        picked.filter { it !in to }.forEach { to.add(it) }
        close()
    }

    Sheet("Choose recipients", onClose = close) {
        Column(
            Modifier.onPreviewKeyEvent { e ->
                when {
                    e.type != KeyEventType.KeyDown -> false
                    e.key == Key.Escape -> true.also { close() }
                    e.key == Key.Enter -> true.also { done() }
                    else -> false
                }
            },
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Field(null, search, Modifier.focusRequester(focus), placeholder = "Search by name or UserID") { search = it }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("${picked.size} selected", Modifier.weight(1f), color = C.ink2, style = MaterialTheme.typography.bodySmall)
                val allShown = shown.isNotEmpty() && shown.all { it.userId in picked }
                Quiet(if (allShown) "Clear" else "Select all", enabled = shown.isNotEmpty() && (allShown || !full)) {
                    if (allShown) {
                        picked.removeAll(shown.map { it.userId }.toSet())
                    } else {
                        shown.filter { it.userId !in picked }.take(MAX_RECIPIENTS - picked.size).forEach { picked.add(it.userId) }
                    }
                }
            }
            if (full) Banner("Limit reached: a message can go to at most $MAX_RECIPIENTS recipients besides you.", Tone.ATTENTION)
            when {
                model.contacts.isEmpty() -> Column(Modifier.fillMaxWidth().padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                    Text("No contacts yet", style = MaterialTheme.typography.titleMedium)
                    Spacer(Modifier.height(8.dp))
                    Secondary("Add a contact…", icon = Glyph.PLUS) { addContact("") }
                }
                shown.isEmpty() -> Column(Modifier.fillMaxWidth().padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                    Text("No contact matches", style = MaterialTheme.typography.titleMedium)
                    Text("“$search”", color = C.ink2, style = MONO)
                    if (runCatching { userIdFromText(search) }.isSuccess) {
                        Spacer(Modifier.height(8.dp))
                        Secondary("Add a contact…", icon = Glyph.PLUS) { addContact(search) }
                    }
                }
                else -> LazyColumn(Modifier.fillMaxWidth().heightIn(max = 340.dp)) {
                    items(shown, key = { it.userId }) { c ->
                        val on = c.userId in picked
                        val can = on || !full
                        fun toggle() { if (on) picked.remove(c.userId) else if (can) picked.add(c.userId) }
                        Row(
                            Modifier.fillMaxWidth().clickable(enabled = can) { toggle() }.padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Checkbox(on, { toggle() }, enabled = can)
                            Avatar(c.displayName)
                            Column(Modifier.weight(1f)) {
                                Text(c.displayName, style = MaterialTheme.typography.labelLarge)
                                Text(grouped(c.userId), color = C.ink2, style = MONO, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                        }
                    }
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Primary(if (added > 0) "Add $added recipient${if (added == 1) "" else "s"}" else "Done") { done() }
                Quiet("Cancel", onClick = close)
            }
        }
    }
}

/** A new contact, by the UserID they share; the directory must list them. */
@Composable
private fun AddContactSheet(model: UserModel, initial: String, close: () -> Unit) {
    var userId by remember { mutableStateOf(initial) }
    // only errors of this sheet; an older one stays on the screen behind
    val before = remember { model.message }
    Sheet("Add a contact", onClose = { if (!model.busy) close() }) {
        Field("UserID", userId, mono = true) { userId = it }
        Hint(
            "Ask the contact for their UserID (Copy my UserID in their app), pasted with or without spaces. Their " +
                "certificates are looked up on the server and checked against the CA.",
        )
        model.message?.takeIf { isError(it) && it != before }?.let { Banner(it, Tone.BAD, onDismiss = { model.message = null }) }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Primary("Add", enabled = userId.isNotBlank(), busy = model.busy) { model.addContact(userId, close) }
            Quiet("Cancel", enabled = !model.busy, onClick = close)
        }
    }
}
