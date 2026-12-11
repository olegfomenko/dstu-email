package ua.messenger.ca

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import java.time.Instant
import java.time.LocalDate
import ua.messenger.protocol.RevocationReason

/** What the register knows of a user: revoked, expired, listed. */
private fun status(u: IssuedUser): Pair<String, Tone> = when {
    u.revoked -> "Revoked" to Tone.BAD
    u.notAfter < Instant.now().epochSecond -> "Expired" to Tone.NEUTRAL
    !u.listed -> "Not listed" to Tone.ATTENTION
    else -> "Issued" to Tone.GOOD
}

/** The users' status filter; each but All shows one [status]. */
private enum class Filter(val label: String) {
    ALL("All"), ISSUED("Issued"), NOT_LISTED("Not listed"), REVOKED("Revoked"), EXPIRED("Expired");

    fun shows(u: IssuedUser) = this == ALL || status(u).first == label
}

/** One CSV field, quoted; a leading = + - or @ is escaped so that a spreadsheet does not run it. */
private fun csvField(s: String): String =
    "\"" + (if (s.isNotEmpty() && s[0] in "=+-@") "'$s" else s).replace("\"", "\"\"") + "\""

/** `users` as CSV, evidence of the quarterly review (4.6): name, UserID, valid until, status. */
internal fun csv(users: List<IssuedUser>): String =
    (listOf(listOf("Name", "UserID", "Valid until", "Status")) +
        users.map { listOf(it.displayName, it.userId, date(it.notAfter), status(it).first) })
        .joinToString("") { row -> row.joinToString(",", postfix = "\r\n", transform = ::csvField) }

/** Whether `u` matches a search, by name or UserID, spaces ignored. */
private fun matches(u: IssuedUser, search: String): Boolean {
    val query = search.filter { !it.isWhitespace() }.lowercase()
    return query.isEmpty() || query in u.displayName.lowercase().filter { !it.isWhitespace() } || query in u.userId
}

/** The register: who was issued, until when, and what is known about each. */
@Composable
fun ColumnScope.UsersSection(model: CaModel, invite: () -> Unit, initToken: () -> Unit, revoke: (IssuedUser) -> Unit) {
    var search by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf(Filter.ALL) }
    val users = model.issued.filter { filter.shows(it) && matches(it, search) }

    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Users", Modifier.weight(1f), style = MaterialTheme.typography.headlineSmall)
        Primary("Invite a user", enabled = !model.busy, icon = Glyph.PLUS, onClick = invite)
        Secondary("Initialize a token", enabled = !model.busy, icon = Glyph.TOKEN, onClick = initToken)
        // the users shown, as filtered and searched
        Secondary("Export CSV", enabled = users.isNotEmpty() && !model.busy, icon = Glyph.SAVE) {
            choose("Export users (CSV)", save = true, name = "users-${LocalDate.now()}.csv")?.let { model.saveCsv(it, csv(users)) }
        }
    }
    Field("Search users", search, placeholder = "Search by name or UserID") { search = it }
    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        Filter.entries.forEach { f -> FilterChip("${f.label} ${model.issued.count(f::shows)}", f == filter) { filter = f } }
    }

    Panel(Modifier.fillMaxWidth().weight(1f)) {
        TableRow(vertical = 10.dp) {
            Box(Modifier.weight(1f)) { SectionLabel("Name") }
            Box(Modifier.weight(2.2f)) { SectionLabel("UserID") }
            Box(Modifier.width(96.dp)) { SectionLabel("Valid until") }
            Box(Modifier.width(236.dp)) { SectionLabel("Status") }
        }
        Rule()
        if (users.isEmpty()) {
            Box(Modifier.fillMaxWidth().padding(24.dp)) {
                Hint(if (model.issued.isEmpty()) "No users yet. Invite a user to enrol them." else "No user matches.")
            }
        }
        LazyColumn(Modifier.fillMaxWidth().weight(1f)) {
            items(users, key = { it.userId }) { UserRow(model, it, revoke) }
        }
    }
}

/** One user: greyed once revoked or expired; Upload again while not listed, Revoke while valid. */
@Composable
private fun UserRow(model: CaModel, u: IssuedUser, revoke: (IssuedUser) -> Unit) {
    val (text, tone) = status(u)
    val ink = if (u.revoked || text == "Expired") C.disabled else C.ink
    TableRow {
        Text(u.displayName, Modifier.weight(1f), color = ink, style = MaterialTheme.typography.labelLarge)
        CopyText(u.userId, "Copy UserID of ${u.displayName}", Modifier.weight(2.2f), ink, copy = !u.revoked)
        Text(date(u.notAfter), Modifier.width(96.dp), color = ink, style = MaterialTheme.typography.bodySmall)
        Row(Modifier.width(236.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Box(Modifier.weight(1f)) { Chip(text, tone) }
            if (text == "Not listed") Secondary("Upload again", enabled = model.server != null && !model.busy) { model.list(u.userId) }
            if (!u.revoked && text != "Expired") Destructive("Revoke", enabled = !model.busy) { revoke(u) }
        }
    }
    Rule(C.sidebar)
}

private fun RevocationReason.label() = name.lowercase().replace('_', ' ').replaceFirstChar { it.uppercase() }

/** 5.4 for one user: the reason, then the CRL signed and uploaded in one step. */
@Composable
fun RevokeSheet(model: CaModel, user: IssuedUser, close: () -> Unit) {
    var reason by remember { mutableStateOf(RevocationReason.KEY_COMPROMISE) }
    Sheet("Revoke ${user.displayName}?", onClose = { if (!model.busy) close() }) {
        Text(grouped(user.userId), style = MONO, color = C.ink2)
        Column {
            Label("Reason")
            RevocationReason.entries.forEach { r ->
                Row(Modifier.fillMaxWidth().clickable { reason = r }, verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(selected = reason == r, onClick = { reason = r })
                    Text(r.label())
                }
            }
        }
        Hint(
            if (model.server != null) "The next CRL is signed and uploaded at once; the user leaves the directory."
            else "Not connected: the CRL is signed now and waits until you upload it.",
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Destructive("Revoke", enabled = !model.busy) { model.revoke(user.userId, reason, close) }
            Quiet("Cancel", enabled = !model.busy, onClick = close)
        }
    }
}
