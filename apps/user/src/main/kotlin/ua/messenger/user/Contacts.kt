package ua.messenger.user

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import ua.messenger.protocol.userIdFromText

@Composable
fun ColumnScope.Contacts(model: UserModel, add: () -> Unit, compose: () -> Unit) {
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
fun RecipientsSheet(model: UserModel, addContact: (String) -> Unit, close: () -> Unit) {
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
fun AddContactSheet(model: UserModel, initial: String, close: () -> Unit) {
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
