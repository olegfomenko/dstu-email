package ua.messenger.android

import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import java.time.Instant
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** A message has at most 63 recipients besides the sender (5.7). */
private const val MAX_RECIPIENTS = 63

/** What the workspace shows: a tab, or a screen over it. */
private sealed interface Page {
    data object Inbox : Page
    data object Sent : Page
    data object Contacts : Page
    data object Me : Page
    class Message(val id: String, val from: Page) : Page
    data object Compose : Page
    data object Recipients : Page
    class AddContact(val from: Page) : Page
}

/** The tabs, in the order a swipe goes through them. */
private val TABS = listOf(Page.Inbox, Page.Sent, Page.Contacts, Page.Me)

private fun expiresIn(date: Long): String {
    val left = date + TTL_SECONDS - Instant.now().epochSecond
    return if (left >= 3600) "expires in ${left / 3600} h" else "expires in ${maxOf(1, left / 60)} min"
}

private fun size(bytes: Long): String = when {
    bytes < 1024 -> "$bytes B"
    bytes < 1024 * 1024 -> "${bytes / 1024} KB"
    else -> String.format(Locale.ROOT, "%.1f MB", bytes / 1048576.0)
}

/** A name for a UserID: the contact's, else the one its messages carry, else the grouped text. */
fun UserModel.nameOf(userId: String) = contacts.find { it.userId == userId }?.displayName
    ?: messages.find { it.from == userId }?.fromName ?: grouped(userId)

/** A UserID shortened for a list: its first three groups and its last. */
fun shortId(userId: String) = grouped(userId).split(' ').let { g -> if (g.size <= 4) g.joinToString(" ") else "${g.take(3).joinToString(" ")} … ${g.last()}" }

/** The draft becomes a reply to `to`; "Re: " is added once. */
private fun UserModel.reply(m: StoredMessage, to: List<String>) {
    draft.clear()
    draft.to.addAll(to.distinct())
    draft.subject = if (m.subject.startsWith("Re:")) m.subject else "Re: ${m.subject}"
}

/** The open identity: Inbox, Sent, Contacts and Me, and the screens they open. */
@Composable
fun Workspace(model: UserModel) {
    val service = model.service ?: return
    var page by remember { mutableStateOf<Page>(Page.Inbox) }
    LaunchedEffect(service) {
        while (true) {
            model.sync()
            delay(30_000)
        }
    }
    LaunchedEffect(service) {
        while (true) {
            delay(5_000)
            model.checkIdle()
        }
    }
    val me = service.profile.userId
    // switching tabs keeps the screen
    Screens(page, key = { if (it in TABS) Page.Inbox else it }) { p ->
        when (p) {
            Page.Inbox, Page.Sent, Page.Contacts, Page.Me -> Tabs(model, p, me) { page = it }
            is Page.Message -> MessageScreen(model, p.id, me, back = { page = p.from }, compose = { page = Page.Compose })
            Page.Compose -> ComposeScreen(model, close = { page = Page.Inbox }, choose = { page = Page.Recipients }, sent = { page = Page.Sent })
            Page.Recipients -> RecipientsScreen(model, done = { page = Page.Compose }, add = { page = Page.AddContact(Page.Recipients) })
            is Page.AddContact -> AddContactScreen(model) { page = p.from }
        }
    }
}

/** The four tabs side by side: a swipe or a tap on a tab slides to the next. */
@Composable
private fun Tabs(model: UserModel, tab: Page, me: String, go: (Page) -> Unit) {
    val pager = rememberPagerState(TABS.indexOf(tab)) { TABS.size }
    val scope = rememberCoroutineScope()
    // the workspace keeps the tab a slide ends on, to come back to it
    LaunchedEffect(pager.settledPage) { go(TABS[pager.settledPage]) }
    val shown = TABS[pager.currentPage]
    Box(Modifier.fillMaxSize()) {
        Column(Modifier.fillMaxSize().statusBarsPadding().navigationBarsPadding()) {
            HorizontalPager(pager, Modifier.weight(1f)) { i ->
                when (TABS[i]) {
                    Page.Inbox -> Mailbox(model, "Inbox", model.messages.filter { it.from != me }, me) { go(Page.Message(it, Page.Inbox)) }
                    Page.Sent -> Mailbox(model, "Sent", model.messages.filter { it.from == me }, me) { go(Page.Message(it, Page.Sent)) }
                    Page.Contacts -> ContactsTab(model, add = { go(Page.AddContact(Page.Contacts)) }) { id ->
                        model.draft.clear()
                        model.draft.to.add(id)
                        go(Page.Compose)
                    }
                    else -> MeTab(model)
                }
            }
            BottomTabs(shown, model.messages.count { it.from != me && !it.read }) { p ->
                scope.launch { pager.animateScrollToPage(TABS.indexOf(p)) }
            }
        }
        if (shown == Page.Inbox || shown == Page.Sent) {
            Box(
                Modifier.align(Alignment.BottomEnd).navigationBarsPadding().padding(end = 16.dp, bottom = 96.dp).size(56.dp)
                    .background(C.accent, RoundedCornerShape(16.dp)).tap(RoundedCornerShape(16.dp)) { go(Page.Compose) }
                    .semantics { contentDescription = "New message" },
                contentAlignment = Alignment.Center,
            ) { GlyphIcon(Glyph.WRITE, Color.White, 22.dp) }
        }
    }
}

@Composable
private fun BottomTabs(tab: Page, unread: Int, go: (Page) -> Unit) {
    Row(Modifier.fillMaxWidth().height(80.dp).background(C.surface).padding(start = 8.dp, end = 8.dp, top = 8.dp, bottom = 16.dp)) {
        listOf(Triple(Page.Inbox, "Inbox", Glyph.INBOX), Triple(Page.Sent, "Sent", Glyph.SEND),
            Triple(Page.Contacts, "Contacts", Glyph.USERS), Triple(Page.Me, "Me", Glyph.ME)).forEach { (p, name, glyph) ->
            val on = p == tab
            Column(
                Modifier.weight(1f).fillMaxSize().tap(RoundedCornerShape(16.dp), role = Role.Tab) { go(p) },
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(4.dp, Alignment.CenterVertically),
            ) {
                Box(
                    Modifier.width(56.dp).height(28.dp).background(if (on) C.accentTint else Color.Transparent, RoundedCornerShape(14.dp)),
                    contentAlignment = Alignment.Center,
                ) {
                    GlyphIcon(glyph, if (on) C.accent else C.ink2)
                    if (p == Page.Inbox && unread > 0) {
                        Box(Modifier.align(Alignment.TopEnd).padding(end = 10.dp, top = 2.dp).size(8.dp).background(C.accent, CircleShape))
                    }
                }
                Text(name, color = if (on) C.accent else C.ink2, style = MaterialTheme.typography.labelMedium)
            }
        }
    }
}

/** The list of a mailbox, newest first. */
@Composable
private fun Mailbox(model: UserModel, title: String, list: List<StoredMessage>, me: String, open: (String) -> Unit) {
    val inbox = title == "Inbox"
    Column(Modifier.fillMaxSize()) {
        Row(Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 10.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Avatar(model.service?.displayName ?: "", 36.dp)
            Column(Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.titleLarge)
                Text(
                    when {
                        model.syncing -> "Checking mail…"
                        else -> model.checkedAt?.let { "Mail checked ${short(it)} · every 30 s" } ?: "Mail is checked every 30 s"
                    },
                    color = C.ink2, style = MaterialTheme.typography.labelMedium,
                )
            }
            RoundButton(Glyph.REFRESH, "Check mail", enabled = !model.syncing) { model.sync() }
        }
        Box(Modifier.padding(horizontal = 16.dp)) { ErrorBanner(model) }
        Box(Modifier.fillMaxWidth().height(1.dp).background(C.divider))
        if (list.isEmpty()) {
            Text(
                if (inbox) "No messages yet" else "Nothing sent in the last 24 hours",
                Modifier.fillMaxWidth().padding(32.dp), color = C.ink2, style = MaterialTheme.typography.bodyMedium,
            )
        }
        LazyColumn(Modifier.fillMaxSize()) {
            items(list, key = { it.id }) { m ->
                val who = if (inbox) m.fromName else "To " + m.to.filter { it != me }.joinToString { model.nameOf(it) }
                val unread = inbox && !m.read
                Row(
                    Modifier.fillMaxWidth().clickable { open(m.id) }.padding(horizontal = 16.dp, vertical = 14.dp),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Box(Modifier.padding(top = 8.dp).size(8.dp).background(if (unread) C.accent else Color.Transparent, CircleShape))
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(who, Modifier.weight(1f), fontWeight = if (unread) FontWeight.SemiBold else FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodyLarge)
                            Text(short(m.date), color = C.ink2, style = MaterialTheme.typography.labelMedium)
                        }
                        Text(m.subject.ifEmpty { "(no subject)" }, color = if (m.subject.isEmpty()) C.ink2 else C.ink, maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodyLarge)
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            if (m.attachments.isNotEmpty()) GlyphIcon(Glyph.ATTACH, C.ink2, 12.dp)
                            Text(
                                (if (m.attachments.isNotEmpty()) "${m.attachments.size} attachment(s) · " else "") + expiresIn(m.date),
                                color = C.ink2, style = MaterialTheme.typography.labelMedium,
                            )
                        }
                    }
                }
                Box(Modifier.fillMaxWidth().height(1.dp).background(C.divider))
            }
        }
    }
}

/** One message: who and when, the text, attachments to save, and Reply for a received one. */
@Composable
private fun MessageScreen(model: UserModel, id: String, me: String, back: () -> Unit, compose: () -> Unit) {
    val m = model.messages.find { it.id == id }
    BackHandler(onBack = back)
    LaunchedEffect(id) { m?.let { model.markRead(it) } }
    if (m == null) {
        LaunchedEffect(Unit) { back() }
        return
    }
    val received = m.from != me
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var saving by remember { mutableStateOf<StoredAttachment?>(null) }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val a = saving
        val s = model.service
        if (uri != null && a != null && s != null) {
            scope.launch {
                model.message = runCatching {
                    withContext(Dispatchers.IO) {
                        context.contentResolver.openOutputStream(uri)?.use { out -> s.attachmentFile(m, a).inputStream().use { it.copyTo(out) } }
                            ?: error("cannot write ${a.name}")
                    }
                    "Saved ${a.name}"
                }.getOrElse { "Save failed: ${it.message}" }
            }
        }
    }
    Screen(
        top = {
            RoundButton(Glyph.BACK, "Back", onClick = back)
            TopTitle(if (received) "Inbox" else "Sent")
            if (received) RoundButton(Glyph.REPLY, "Reply") { model.reply(m, listOf(m.from)); compose() }
        },
        bottom = if (received) {
            {
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Secondary("Reply", icon = Glyph.REPLY, modifier = Modifier.weight(1f)) { model.reply(m, listOf(m.from)); compose() }
                    Secondary("Reply all", modifier = Modifier.weight(1f)) { model.reply(m, (listOf(m.from) + m.to).filter { it != me }); compose() }
                }
            }
        } else null,
    ) {
        ErrorBanner(model)
        Text(m.subject.ifEmpty { "(no subject)" }, style = MaterialTheme.typography.titleLarge)
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Avatar(m.fromName)
            Column(Modifier.weight(1f)) {
                Text(m.fromName, style = MaterialTheme.typography.labelLarge)
                Text(shortId(m.from), style = MONO.copy(color = C.ink2, fontSize = MaterialTheme.typography.labelMedium.fontSize))
            }
            Text(dateTime(m.date), color = C.ink2, style = MaterialTheme.typography.labelMedium)
        }
        @OptIn(ExperimentalLayoutApi::class)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("to " + m.to.joinToString { if (it == me) "you" else model.nameOf(it) }, color = C.ink2, style = MaterialTheme.typography.bodySmall)
            Chip(expiresIn(m.date).replaceFirstChar { it.uppercase() })
        }
        SelectionContainer { Text(m.body, style = MaterialTheme.typography.bodyLarge) }
        if (m.attachments.isNotEmpty()) {
            SectionLabel("${m.attachments.size} attachment(s)")
            m.attachments.forEach { a ->
                Row(
                    Modifier.fillMaxWidth().border(1.dp, C.line, RoundedCornerShape(12.dp)).padding(start = 12.dp, top = 6.dp, bottom = 6.dp, end = 4.dp),
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    GlyphIcon(Glyph.FILE, C.accent, 20.dp)
                    Column(Modifier.weight(1f)) {
                        Text(a.name, maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.labelLarge)
                        Text("${a.mediaType} · ${size(a.size)}", color = C.ink2, style = MaterialTheme.typography.labelMedium)
                    }
                    RoundButton(Glyph.SAVE, "Save ${a.name}") {
                        saving = a
                        save.launch(a.name)
                    }
                }
            }
        }
    }
}

/** The draft: recipients, subject, text and files; Send. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ComposeScreen(model: UserModel, close: () -> Unit, choose: () -> Unit, sent: () -> Unit) {
    val draft = model.draft
    val context = LocalContext.current
    val attach = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        uris.forEach { uri ->
            runCatching { copyToCache(context, uri, "attach") }
                .onSuccess { draft.files.add(it) }
                .onFailure { model.message = "Attach failed: ${it.message}" }
        }
    }
    BackHandler(enabled = !model.busy, onBack = close)
    Screen(
        top = {
            RoundButton(Glyph.CLOSE, "Close; the draft is kept", enabled = !model.busy, onClick = close)
            TopTitle("New message")
            Row(
                Modifier.height(40.dp).background(if (draft.to.isNotEmpty() && !model.busy) C.accent else C.divider, RoundedCornerShape(12.dp))
                    .tap(RoundedCornerShape(12.dp), draft.to.isNotEmpty() && !model.busy) { model.send(sent) }
                    .padding(horizontal = 16.dp),
                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                GlyphIcon(Glyph.SEND, Color.White, 16.dp)
                Text(if (model.busy) "Sending…" else "Send", color = Color.White, style = MaterialTheme.typography.labelLarge)
            }
        },
    ) {
        ErrorBanner(model)
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Label("To")
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                if (draft.to.isEmpty()) Text("No recipients yet", color = C.disabled, style = MaterialTheme.typography.bodyMedium)
                draft.to.forEach { id ->
                    Row(
                        Modifier.heightIn(min = 32.dp).background(C.accentTint, RoundedCornerShape(16.dp)).tap(RoundedCornerShape(16.dp)) { draft.to.remove(id) }
                            .semantics { contentDescription = "Remove ${model.nameOf(id)}" }.padding(horizontal = 12.dp),
                        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Text(model.nameOf(id), color = C.accent, style = MaterialTheme.typography.labelLarge)
                        GlyphIcon(Glyph.CLOSE, C.accent, 12.dp)
                    }
                }
            }
            Link("Choose recipients", Glyph.PLUS, enabled = !model.busy, onClick = choose)
        }
        Field("Subject", draft.subject) { draft.subject = it }
        Field("Message", draft.body, lines = 8) { draft.body = it }
        draft.files.forEach { f ->
            Row(
                Modifier.fillMaxWidth().border(1.dp, C.line, RoundedCornerShape(12.dp)).padding(start = 12.dp, top = 4.dp, bottom = 4.dp, end = 4.dp),
                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                GlyphIcon(Glyph.FILE, C.accent)
                Text("${f.name} · ${size(f.length())}", Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodyMedium)
                RoundButton(Glyph.CLOSE, "Remove ${f.name}", enabled = !model.busy) { draft.files.remove(f) }
            }
        }
        Link("Attach a file", Glyph.ATTACH, enabled = !model.busy) { attach.launch(arrayOf("*/*")) }
        Hint("Encrypted for each recipient and signed with your key. Deleted after 24 hours.")
        Spacer(Modifier.height(8.dp))
    }
}

/** Contacts to tick as recipients, up to 63. */
@Composable
private fun RecipientsScreen(model: UserModel, done: () -> Unit, add: () -> Unit) {
    val draft = model.draft
    var search by remember { mutableStateOf("") }
    BackHandler(onBack = done)
    Screen(
        top = {
            RoundButton(Glyph.BACK, "Back to the message", onClick = done)
            TopTitle("Choose recipients")
            Box(
                Modifier.height(40.dp).background(C.accent, RoundedCornerShape(12.dp)).tap(RoundedCornerShape(12.dp), onClick = done).padding(horizontal = 16.dp),
                contentAlignment = Alignment.Center,
            ) { Text("Done", color = Color.White, style = MaterialTheme.typography.labelLarge) }
        },
    ) {
        Field("Search contacts", search, placeholder = "Name or UserID") { search = it }
        val q = search.filter { !it.isWhitespace() }.lowercase()
        val shown = model.contacts.filter { q.isEmpty() || q in it.displayName.lowercase().filter { c -> !c.isWhitespace() } || q in it.userId }
        Hint("${draft.to.size} selected · up to $MAX_RECIPIENTS")
        if (model.contacts.isEmpty()) Hint("No contacts yet. Add one by UserID.")
        Column {
            shown.forEach { c ->
                val on = c.userId in draft.to
                val can = on || draft.to.size < MAX_RECIPIENTS
                Row(
                    Modifier.fillMaxWidth().clickable(enabled = can, role = Role.Checkbox) { if (on) draft.to.remove(c.userId) else draft.to.add(c.userId) }
                        .semantics { contentDescription = c.displayName + if (on) ", selected" else "" }.padding(vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Box(
                        Modifier.size(22.dp).background(if (on) C.accent else Color.Transparent, RoundedCornerShape(6.dp))
                            .border(2.dp, if (on) C.accent else C.border, RoundedCornerShape(6.dp)),
                        contentAlignment = Alignment.Center,
                    ) { if (on) GlyphIcon(Glyph.CHECK, Color.White, 14.dp) }
                    Avatar(c.displayName, 36.dp)
                    Column(Modifier.weight(1f)) {
                        Text(c.displayName, style = MaterialTheme.typography.labelLarge)
                        Text(shortId(c.userId), style = MONO.copy(color = C.ink2, fontSize = MaterialTheme.typography.labelMedium.fontSize))
                    }
                }
                Box(Modifier.fillMaxWidth().height(1.dp).background(C.divider))
            }
        }
        Link("Add a contact by UserID", Glyph.PLUS, onClick = add)
    }
}
