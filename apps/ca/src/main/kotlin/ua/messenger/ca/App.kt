package ua.messenger.ca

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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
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
import androidx.compose.ui.unit.dp
import java.io.File
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import kotlinx.coroutines.delay

private val DATE: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZoneOffset.UTC)
private val DATE_TIME: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneId.systemDefault())

/** A day, in UTC as certificates count it. */
fun date(seconds: Long): String = DATE.format(Instant.ofEpochSecond(seconds))

fun date(seconds: ULong): String = date(seconds.toLong())

/** A moment, in the operator's time zone. */
fun dateTime(seconds: Long): String = DATE_TIME.format(Instant.ofEpochSecond(seconds))

/** The screens before a CA is open. */
private enum class Start { CHOOSE, CREATE, OPEN }

@Composable
fun App() {
    val scope = rememberCoroutineScope()
    val model = remember { CaModel(scope) }
    var start by remember { mutableStateOf(Start.CHOOSE) }
    // after Close, the choice of create or open again
    LaunchedEffect(model.ca == null) { if (model.ca == null) start = Start.CHOOSE }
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
                if (model.ca != null) {
                    Workspace(model)
                } else {
                    when (start) {
                        Start.CHOOSE -> ChooseScreen { start = it }
                        Start.CREATE -> CreateScreen(model) { start = Start.CHOOSE }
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
private fun ErrorBanner(model: CaModel) {
    model.message?.takeIf { isError(it) }?.let { Banner(it, Tone.BAD, onDismiss = { model.message = null }) }
}

@Composable
private fun NoCaPill() = Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.CenterEnd) { Chip("No CA open", Tone.NEUTRAL) }

/** A centred form under a top bar with a way back. */
@Composable
private fun FormScreen(model: CaModel, title: String, back: () -> Unit, content: @Composable ColumnScope.() -> Unit) {
    TopBar {
        Breadcrumb("Back", title) { if (!model.busy) back() }
        NoCaPill()
    }
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 48.dp, vertical = 40.dp),
    ) {
        Column(Modifier.widthIn(max = 560.dp), verticalArrangement = Arrangement.spacedBy(20.dp)) {
            Text(title, style = MaterialTheme.typography.headlineSmall)
            ErrorBanner(model)
            content()
        }
    }
}

/** A passphrase typed twice; reports `null` until both match and are not empty. */
@Composable
private fun NewPassphrase(label: String = "Passphrase", onChange: (String?) -> Unit) {
    var first by remember { mutableStateOf("") }
    var second by remember { mutableStateOf("") }
    fun report() = onChange(first.takeIf { it.isNotEmpty() && it == second })
    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Field(label, first, Modifier.weight(1f), password = true) {
            first = it
            report()
        }
        val mismatch = second.isNotEmpty() && second != first
        Field("Repeat passphrase", second, Modifier.weight(1f), password = true, error = "does not match".takeIf { mismatch }) {
            second = it
            report()
        }
    }
}

@Composable
private fun ChooseScreen(go: (Start) -> Unit) {
    TopBar {
        Text("UA Messenger CA", style = MaterialTheme.typography.labelLarge)
        NoCaPill()
    }
    Box(Modifier.fillMaxSize().padding(40.dp), contentAlignment = Alignment.Center) {
        Column(Modifier.width(560.dp), verticalArrangement = Arrangement.spacedBy(24.dp)) {
            Text("Certification authority", style = MaterialTheme.typography.headlineSmall)
            Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                ChoiceCard("Create a new CA", Glyph.PLUS, primary = true, Modifier.weight(1f)) { go(Start.CREATE) }
                ChoiceCard("Open an existing CA", Glyph.FOLDER, primary = false, Modifier.weight(1f)) { go(Start.OPEN) }
            }
        }
    }
}

@Composable
private fun CreateScreen(model: CaModel, back: () -> Unit) {
    var dir by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("") }
    var serverName by remember { mutableStateOf("localhost") }
    var days by remember { mutableStateOf("3650") }
    var passphrase by remember { mutableStateOf<String?>(null) }

    FormScreen(model, "Create a new CA", back) {
        Hint(
            "The folder must hold no CA yet. The CA gets CA_root and the server's TLS certificate; its keys open with " +
                "the passphrase, asked for every time the CA is opened.",
        )
        FolderField("CA folder", dir) { dir = it }
        Field("CA name", name) { name = it }
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Field("Server DNS name", serverName, Modifier.weight(2f), mono = true) { serverName = it }
            Field("Validity, days", days, Modifier.weight(1f)) { days = it }
        }
        NewPassphrase { passphrase = it }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            val d = days.toIntOrNull()?.takeIf { it > 0 }
            val p = passphrase
            Primary(
                "Create CA",
                enabled = dir.isNotBlank() && name.isNotBlank() && serverName.isNotBlank() && d != null && p != null,
                busy = model.busy,
            ) { if (d != null && p != null) model.create(File(dir), p, name, serverName, d) }
            Quiet("Cancel", enabled = !model.busy, onClick = back)
        }
    }
}

@Composable
private fun OpenScreen(model: CaModel, back: () -> Unit) {
    var dir by remember { mutableStateOf("") }
    var passphrase by remember { mutableStateOf("") }

    FormScreen(model, "Open an existing CA", back) {
        Hint("A CA folder, or a backup of one, opens with the CA's passphrase.")
        FolderField("CA folder", dir) { dir = it }
        Field("Passphrase", passphrase, password = true) { passphrase = it }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Primary("Open", enabled = dir.isNotBlank(), busy = model.busy) { model.open(File(dir), passphrase) }
            Quiet("Cancel", enabled = !model.busy, onClick = back)
        }
    }
}

private enum class Section { USERS, ENROLMENTS, SERVER, TOKEN }

/** The sheet over the workspace, if any. */
private sealed interface Open {
    data object Invite : Open
    class Invited(val invitation: NewInvitation) : Open
    class Reviewing(val invitation: Invitation) : Open
    class Revoking(val user: IssuedUser) : Open
}

/** How often the CA checks its open invitations on its own while connected. */
private const val CHECK_EVERY_MS = 60_000L

@Composable
private fun Workspace(model: CaModel) {
    val ca = model.ca ?: return
    var section by remember { mutableStateOf(Section.USERS) }
    var open by remember { mutableStateOf<Open?>(null) }
    val name = model.info?.subject?.removePrefix("CN=") ?: ""
    val server = model.server

    // the automatic check, while connected
    LaunchedEffect(server) {
        while (server != null) {
            model.check(quiet = true)
            delay(CHECK_EVERY_MS)
        }
    }

    Box(Modifier.fillMaxSize()) {
        Column(Modifier.fillMaxSize()) {
            WorkspaceBar(model, name) { section = Section.SERVER }
            Row(Modifier.fillMaxSize()) {
                WorkspaceSidebar(model, name, section) { section = it }
                Column(Modifier.weight(1f).fillMaxSize().padding(24.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    ErrorBanner(model)
                    PendingCrlBanner(model)
                    when (section) {
                        Section.USERS -> UsersSection(
                            model, invite = { open = Open.Invite }, initToken = { section = Section.TOKEN },
                            revoke = { open = Open.Revoking(it) },
                        )
                        Section.ENROLMENTS -> EnrolmentsSection(
                            model, invite = { open = Open.Invite }, review = { open = Open.Reviewing(it) },
                        )
                        Section.SERVER -> ServerSection(model, ca)
                        Section.TOKEN -> TokenSection(model, invite = { open = Open.Invite }) {
                            section = Section.USERS
                            model.tokenRun = null
                        }
                    }
                }
            }
        }

        when (val o = open) {
            null -> {}
            Open.Invite -> InviteSheet(model, close = { open = null }) { open = Open.Invited(it) }
            is Open.Invited -> InvitedSheet(o.invitation) {
                open = null
                section = Section.ENROLMENTS
            }
            is Open.Reviewing -> ReviewSheet(model, o.invitation) { open = null }
            is Open.Revoking -> RevokeSheet(model, o.user) { open = null }
        }
    }
}

/** The CA's name, the connection, the last check, Check now and Close CA. */
@Composable
private fun WorkspaceBar(model: CaModel, name: String, toServer: () -> Unit) {
    val server = model.server
    TopBar {
        Breadcrumb(null, "UA Messenger CA")
        Text("/", color = C.border)
        Text(name, Modifier.weight(1f), color = C.ink2, style = MaterialTheme.typography.labelLarge)
        Box(Modifier.clickable(onClick = toServer)) {
            if (server != null) Chip("Connected · ${server.host}:${server.port}", Tone.GOOD)
            else Chip("Not connected", Tone.NEUTRAL)
        }
        model.checkedAt?.let { Hint("Checked ${ago(it)}") }
        Secondary("Check now", enabled = server != null && !model.busy, icon = Glyph.REFRESH) { model.check() }
        Secondary("Close CA", enabled = !model.busy) { model.close() }
    }
}

/** The CA with its validity, the sections, and the backup. */
@Composable
private fun WorkspaceSidebar(model: CaModel, name: String, section: Section, go: (Section) -> Unit) {
    val info = model.info
    Sidebar {
        Text(name, Modifier.padding(horizontal = 12.dp), style = MaterialTheme.typography.titleMedium)
        if (info != null) {
            Text(
                "valid ${date(info.notBefore)} to ${date(info.notAfter)}",
                Modifier.padding(horizontal = 12.dp), color = C.ink2, style = MaterialTheme.typography.bodySmall,
            )
        }
        Spacer(Modifier.height(12.dp))

        val waiting = model.invitations.count { waitsForReview(model, it) }
        NavItem("Users", Glyph.USERS, model.issued.size, section == Section.USERS || section == Section.TOKEN) {
            go(Section.USERS)
        }
        NavItem("Enrolments", Glyph.INBOX, waiting.takeIf { it > 0 }, section == Section.ENROLMENTS) { go(Section.ENROLMENTS) }
        NavItem("Server", Glyph.SERVER, null, section == Section.SERVER) { go(Section.SERVER) }
        Spacer(Modifier.weight(1f))

        Secondary("Back up CA…", enabled = !model.busy, modifier = Modifier.fillMaxWidth(), icon = Glyph.UPLOAD) {
            choose("Folder for the CA backup", folder = true)?.let { model.backup(it) }
        }
    }
}

/** A signed CRL the server has not applied, until it is uploaded. */
@Composable
private fun PendingCrlBanner(model: CaModel) {
    val number = model.pendingCrl ?: return
    Banner(
        "CRL $number is signed but not applied by the server. Until it is uploaded, the revoked users stay listed.",
        Tone.ATTENTION, action = "Upload CRL".takeIf { model.server != null && !model.busy },
        onAction = { model.uploadCrl() },
    )
}

/** "2 min ago", refreshed while shown. */
@Composable
private fun ago(seconds: Long): String {
    var now by remember { mutableStateOf(Instant.now().epochSecond) }
    LaunchedEffect(Unit) {
        while (true) {
            delay(15_000)
            now = Instant.now().epochSecond
        }
    }
    val minutes = (now - seconds) / 60
    return when {
        minutes < 1 -> "just now"
        minutes < 60 -> "$minutes min ago"
        else -> "${minutes / 60} h ago"
    }
}
