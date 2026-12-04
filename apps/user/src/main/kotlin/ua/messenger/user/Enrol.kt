package ua.messenger.user

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import java.io.File
import java.time.Instant
import ua.messenger.protocol.EnrolmentState
import ua.messenger.protocol.caFingerprint
import ua.messenger.protocol.certificateInfo

/** The steps of a new identity. */
private val STEPS = listOf("Server file", "Code", "Keys", "Folder")

/** The code is 26 base32 characters. */
private const val CODE_LENGTH = 26

/** How often the waiting screen checks on its own. */
private const val CHECK_EVERY_MS = 60_000L

/** A label over its value. */
@Composable
private fun Item(label: String, value: String, mono: Boolean = false) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        SectionLabel(label)
        SelectionContainer { Text(value, style = if (mono) MONO else MaterialTheme.typography.bodyMedium) }
    }
}

/** A full-width panel around padded content. */
@Composable
private fun Card(gap: Dp = 12.dp, content: @Composable ColumnScope.() -> Unit) {
    Panel(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(gap), content = content)
    }
}

/** The step numbers, done ones ticked. */
@Composable
private fun Steps(current: Int) {
    Row(horizontalArrangement = Arrangement.spacedBy(16.dp), verticalAlignment = Alignment.CenterVertically) {
        STEPS.forEachIndexed { i, name ->
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                Box(
                    Modifier.size(20.dp).background(if (i <= current) C.accentTint else C.sidebar, CircleShape),
                    contentAlignment = Alignment.Center,
                ) {
                    if (i < current) GlyphIcon(Glyph.CHECK, C.accent, 12.dp)
                    else Text("${i + 1}", color = if (i == current) C.accent else C.ink2, style = MaterialTheme.typography.labelSmall)
                }
                Text(name, color = if (i == current) C.ink else C.ink2, style = MaterialTheme.typography.labelLarge)
            }
        }
    }
}

/** One row of a list of steps: the name, and where it stands. */
@Composable
private fun StepRow(name: String, status: @Composable () -> Unit) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(name, Modifier.weight(1f))
        status()
    }
}

/** What the steps of a new identity collect, kept while the user moves between them. */
private class NewIdentity {
    var step by mutableIntStateOf(0)
    var file by mutableStateOf("")
    var code by mutableStateOf("")
    var found by mutableStateOf<Found?>(null)
    var onToken by mutableStateOf(true)
    var serial by mutableStateOf<String?>(null)
    var pin by mutableStateOf("")
    var passphrase by mutableStateOf("")
    var repeat by mutableStateOf("")
    var dir by mutableStateOf("")
}

/** 5.3 from the user's side: server file, code, where the keys go, folder; then the requests. */
@Composable
fun NewIdentityScreen(model: UserModel, back: () -> Unit) {
    val form = remember { NewIdentity() }
    val server = remember(form.file) { form.file.takeIf { it.isNotBlank() }?.let { runCatching { readServerFile(File(it)) } } }
    val profile = server?.getOrNull()

    FormScreen(model, "New identity", back = { if (form.step > 0) form.step-- else back() }) {
        Steps(form.step)
        when (form.step) {
            0 -> ServerStep(form, server, back)
            1 -> CodeStep(model, form, profile)
            2 -> KeysStep(model, form)
            else -> FolderStep(model, form, profile)
        }
    }
}

/** 1: the server file, with the CA fingerprint the user compares. */
@Composable
private fun ServerStep(form: NewIdentity, server: Result<ServerProfile>?, back: () -> Unit) {
    val profile = server?.getOrNull()
    FolderField("Server file (.$SERVER_EXTENSION)", form.file, folder = false) { form.file = it }
    server?.exceptionOrNull()?.let { Banner("Not a server file: ${it.message}", Tone.BAD) }
    profile?.let { p ->
        val ca = remember(p) { p.caRoot.hexToByteArray() }
        Card {
            Item("Server", "${p.server.host}:${p.server.port}", mono = true)
            Item("CA", remember(p) { certificateInfo(ca).subject.removePrefix("CN=") })
            Item("CA fingerprint", grouped(remember(p) { caFingerprint(ca) }), mono = true)
            Hint("Compare it with the fingerprint your CA gave you.")
        }
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Primary("Continue", enabled = profile != null) { form.step = 1 }
        Quiet("Cancel", onClick = back)
    }
}

/** 2: the code, then the invitation it finds, which the user confirms is theirs. */
@Composable
private fun CodeStep(model: UserModel, form: NewIdentity, profile: ServerProfile?) {
    Field("Code", form.code, mono = true, grouped = true, placeholder = "From your CA, $CODE_LENGTH characters") {
        form.code = it.filter { c -> c.isLetterOrDigit() }.lowercase().take(CODE_LENGTH)
        form.found = null
    }

    val found = form.found
    if (found == null) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Primary("Find invitation", enabled = profile != null && form.code.length == CODE_LENGTH, busy = model.busy) {
                profile?.let { model.find(it, form.code) { r -> form.found = r } }
            }
            Quiet("Back", enabled = !model.busy) { form.step = 0 }
        }
        return
    }

    Card(gap = 6.dp) {
        Text("You are invited as ${found.info.displayName}", style = MaterialTheme.typography.titleMedium)
        Hint("Complete before ${dateTime(found.info.expiresAt.toLong())}")
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Primary("This is me") { form.step = 2 }
        Secondary("Not me") {
            form.found = null
            form.code = ""
            model.message = "Not your invitation: check the code with your CA"
        }
    }
}

/** 3: where the keys go: the token plugged in with its PIN, or a file under a passphrase. */
@Composable
private fun KeysStep(model: UserModel, form: NewIdentity) {
    Label("Where to keep your keys")
    Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
        ChoiceCard("On a token", Glyph.TOKEN, primary = form.onToken, Modifier.weight(1f)) { form.onToken = true }
        ChoiceCard("In an encrypted file", Glyph.FILE, primary = !form.onToken, Modifier.weight(1f)) { form.onToken = false }
    }

    val ready = if (form.onToken) {
        val token = TokenStatus(model)
        if (form.serial != token?.serial) form.serial = token?.serial
        PinField(form.pin) { form.pin = it }
        token != null && form.pin.length in 4..64
    } else {
        Field("Passphrase", form.passphrase, password = true) { form.passphrase = it }
        Field(
            "Repeat passphrase", form.repeat, password = true,
            error = "does not match".takeIf { form.repeat.isNotEmpty() && form.repeat != form.passphrase },
        ) { form.repeat = it }
        form.passphrase.isNotEmpty() && form.passphrase == form.repeat
    }

    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Primary("Continue", enabled = ready) { form.step = 3 }
        Quiet("Back") { form.step = 1 }
    }
}

/** 4: the folder and a summary; then the keys are made and the requests sent. */
@Composable
private fun FolderStep(model: UserModel, form: NewIdentity, profile: ServerProfile?) {
    FolderField("Identity folder", form.dir) { form.dir = it }
    Card {
        Item("Invited as", form.found?.info?.displayName ?: "")
        profile?.let { Item("Server", "${it.server.host}:${it.server.port}", mono = true) }
        Item("Keys", if (form.onToken) "On a token · ${form.serial ?: ""}" else "In an encrypted file")
    }
    if (model.busy) {
        val keysMade = model.enrolStep > 0
        Card(gap = 8.dp) {
            StepRow("Create keys") { if (keysMade) Chip("Done", Tone.GOOD) else Chip("Running", Tone.ATTENTION) }
            StepRow("Send request") { if (keysMade) Chip("Sending", Tone.ATTENTION) else Chip("Pending", Tone.NEUTRAL) }
        }
    }

    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        val found = form.found
        val enabled = form.dir.isNotBlank() && found != null && profile != null
        Primary("Create keys and send request", enabled = enabled, busy = model.busy) {
            if (found != null && profile != null) {
                model.enrol(File(form.dir), profile, found, form.onToken, if (form.onToken) form.pin else form.passphrase)
            }
        }
        Quiet("Back", enabled = !model.busy) { form.step = 2 }
    }
}

/** "2 min ago", refreshed while shown. */
@Composable
private fun ago(seconds: Long): String {
    var now by remember { mutableStateOf(Instant.now().epochSecond) }
    Repeat(Unit, 15_000) { now = Instant.now().epochSecond }
    val minutes = (now - seconds) / 60
    return when {
        minutes < 1 -> "just now"
        minutes < 60 -> "$minutes min ago"
        else -> "${minutes / 60} h ago"
    }
}

/** The open enrolment, waiting for the CA; what the app does on its own runs at each check. */
@Composable
fun WaitingScreen(model: UserModel) {
    val e = model.enrolment ?: return
    val p = model.enrolSaved ?: e.pending
    Repeat(e, CHECK_EVERY_MS) { model.checkEnrolment(quiet = true) }
    if (e.token != null) Repeat(e, 2_000) { model.checkToken() }
    val approved = p.approvedAt

    IdentityBar(p.displayName) {
        Chip("Enrolment pending", Tone.ATTENTION)
        Destructive("Close") { model.close() }
    }
    Body {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Waiting for your CA", style = MaterialTheme.typography.headlineSmall)
            Hint("Complete before ${dateTime(p.expiresAt)}")
        }
        ErrorBanner(model)
        Card(gap = 10.dp) {
            StepRow("Request sent") {
                val at = p.requestedAt
                if (at != null) Text(dateTime(at), color = C.ink2) else Chip("Not sent yet", Tone.ATTENTION)
            }
            StepRow("CA review") {
                if (approved != null) Text("Approved ${dateTime(approved)}", color = C.ink2) else Chip("In progress", Tone.ATTENTION)
            }
            StepRow("Key check") { if (approved != null) Chip("Running", Tone.ATTENTION) else Chip("Automatic", Tone.NEUTRAL) }
            StepRow("Certificates") { Chip("Pending", Tone.NEUTRAL) }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
            Secondary("Check now", enabled = !model.busy, icon = Glyph.REFRESH) { model.checkEnrolment() }
            model.enrolCheckedAt?.let { Hint("Checked ${ago(it)}") }
        }
        Hint("You can close the app. Open this identity again to continue.")
        // the state only names where it stood; the steps above read the saved times
        if (model.enrolState == EnrolmentState.Invited) Hint("The request is sent again at the next check.")
    }
}

/** An enrolment that ended without certificates; the keys are gone. */
@Composable
fun EndedScreen(model: UserModel, again: () -> Unit, close: () -> Unit) {
    val ended = model.ended ?: return
    val reason = ended.reason

    IdentityBar(ended.displayName) {
        if (reason != null) Chip("Rejected", Tone.BAD) else Chip("Expired", Tone.NEUTRAL)
        Destructive("Close") {
            model.ended = null
            close()
        }
    }
    Body {
        if (reason != null) {
            Text("Your CA rejected the enrolment", style = MaterialTheme.typography.headlineSmall)
            Item("Reason", reason)
            Hint("Your keys were deleted. Contact your CA.")
        } else {
            Text("The invitation expired", style = MaterialTheme.typography.headlineSmall)
            Hint("Ask your CA for a new one.")
        }
        Primary("Start again") {
            model.ended = null
            again()
        }
    }
}
