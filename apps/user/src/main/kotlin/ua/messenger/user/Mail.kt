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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.key.key
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import java.time.Instant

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

/** A name for a UserID: the contact's, else the grouped text. */
private fun UserModel.nameOf(userId: String) = contacts.find { it.userId == userId }?.displayName ?: grouped(userId)

/** The draft becomes a reply to `to`; "Re: " is added once. */
private fun UserModel.reply(m: StoredMessage, to: List<String>) {
    draft.clear()
    draft.to.addAll(to.distinct())
    draft.subject = if (m.subject.startsWith("Re:")) m.subject else "Re: ${m.subject}"
}

@Composable
fun ColumnScope.Mailbox(model: UserModel, title: String, list: List<StoredMessage>, me: String, compose: () -> Unit) {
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
                        MessageRow(m, who, m.id == selected) {
                            selected = m.id
                            model.markRead(m)
                        }
                    }
                }
            }
        }
        Panel(Modifier.weight(1f).fillMaxHeight()) {
            val m = shown.find { it.id == selected }
            if (m == null) {
                Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) { Hint("No message selected") }
            } else {
                MessageView(model, m, inbox, me, compose)
            }
        }
    }
}

/** One message in a mailbox list: who, when, the subject, and the first line or the attachments. */
@Composable
private fun MessageRow(m: StoredMessage, who: String, selected: Boolean, select: () -> Unit) {
    Column(
        Modifier.fillMaxWidth().background(if (selected) C.accentTint else C.surface)
            .clickable(onClick = select).padding(horizontal = 14.dp, vertical = 10.dp),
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

/** The open message: header, text, attachments to save, and Reply for a received one. */
@Composable
private fun MessageView(model: UserModel, m: StoredMessage, inbox: Boolean, me: String, compose: () -> Unit) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Text(m.subject.ifBlank { "(no subject)" }, style = MaterialTheme.typography.titleLarge)
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Avatar(if (inbox) m.fromName else model.service?.displayName.orEmpty())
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
                Hint(dateTime(m.date))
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

/** A new message to contacts; the sender gets it in Sent. The draft outlives section switches. */
@Composable
fun ColumnScope.Compose(model: UserModel, choose: () -> Unit, onSent: () -> Unit) {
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
