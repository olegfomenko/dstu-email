package ua.messenger.android

import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import java.io.File
import java.time.Instant
import kotlinx.coroutines.delay
import ua.messenger.protocol.caFingerprint
import ua.messenger.protocol.certificateInfo

private val STEPS = listOf("Server file", "Code", "Keys")

/** The code is 26 base32 characters. */
private const val CODE_LENGTH = 26

/** 5.3 from the user's side: the server file, the code, where the keys go; then the requests go. */
@Composable
fun NewIdentityScreen(model: UserModel, dir: File, back: () -> Unit) {
    val context = LocalContext.current
    var step by remember { mutableIntStateOf(0) }
    var fileName by remember { mutableStateOf<String?>(null) }
    var server by remember { mutableStateOf<Result<ServerProfile>?>(null) }
    var code by remember { mutableStateOf("") }
    var found by remember { mutableStateOf<Found?>(null) }
    var onToken by remember { mutableStateOf(true) }
    var pin by remember { mutableStateOf("") }
    var passphrase by remember { mutableStateOf("") }
    var repeat by remember { mutableStateOf("") }
    val profile = server?.getOrNull()

    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            server = runCatching {
                val file = copyToCache(context, uri, "server")
                fileName = file.name
                readServerFile(file).also { file.delete() }
            }
        }
    }

    fun previous() = if (step > 0) step-- else back()
    BackHandler(enabled = !model.busy) { previous() }

    Screen(
        top = {
            RoundButton(Glyph.BACK, "Back", enabled = !model.busy) { previous() }
            TopTitle("New identity")
        },
        bottom = {
            when (step) {
                0 -> Primary("Continue", enabled = profile != null) { step = 1 }
                1 -> {
                    val f = found
                    if (f == null) {
                        Primary("Find invitation", enabled = profile != null && code.length == CODE_LENGTH, busy = model.busy) {
                            profile?.let { model.find(it, code) { r -> found = r } }
                        }
                    } else {
                        Primary("This is me") { step = 2 }
                        Secondary("Not me") {
                            found = null
                            code = ""
                            model.message = "Not your invitation: check the code with your CA"
                        }
                    }
                }
                else -> {
                    val ready = if (onToken) pin.length in 4..64 && Usb.allowed() else passphrase.isNotEmpty() && passphrase == repeat
                    val f = found
                    Primary("Create keys and send request", enabled = ready && f != null && profile != null, busy = model.busy) {
                        if (f != null && profile != null) model.enrol(dir, profile, f, onToken, if (onToken) pin else passphrase)
                    }
                }
            }
        },
    ) {
        Stepper(step, STEPS)
        ErrorBanner(model)
        when (step) {
            0 -> {
                Label("Server file")
                Row(
                    Modifier.fillMaxWidth().background(C.surface, RoundedCornerShape(12.dp)).border(1.dp, C.border, RoundedCornerShape(12.dp))
                        .tap(RoundedCornerShape(12.dp)) { pick.launch(arrayOf("*/*")) }.padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    GlyphIcon(Glyph.FILE, C.accent, 20.dp)
                    Text(fileName ?: "Choose the .$SERVER_EXTENSION file from your CA", Modifier.weight(1f), style = MaterialTheme.typography.labelLarge)
                    Text(if (fileName == null) "Choose" else "Change", color = C.accent, style = MaterialTheme.typography.labelLarge)
                }
                server?.exceptionOrNull()?.let { Banner("Not a server file: ${it.message}", Tone.BAD) }
                profile?.let { p ->
                    val ca = remember(p) { p.caRoot.hexToByteArray() }
                    Card {
                        Item("Server", "${p.server.host}:${p.server.port}", mono = true)
                        Item("CA", remember(p) { certificateInfo(ca).subject.removePrefix("CN=") })
                        Item("CA fingerprint", grouped(remember(p) { caFingerprint(ca) }), mono = true)
                        Hint("Compare it with the fingerprint your CA gave you, group by group.")
                    }
                }
            }
            1 -> {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Field("Code", code, mono = true, grouped = true, placeholder = "From your CA, $CODE_LENGTH characters") {
                        code = it.filter { c -> c.isLetterOrDigit() }.lowercase().take(CODE_LENGTH)
                        found = null
                    }
                    Hint("Spaces and capitals do not matter.")
                }
                found?.let { f ->
                    Card(gap = 6.dp) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            GlyphIcon(Glyph.CHECK, Tone.GOOD.fg, 16.dp)
                            Text("Invitation found", color = Tone.GOOD.fg, style = MaterialTheme.typography.bodySmall)
                        }
                        Text("You are invited as ${f.info.displayName}", style = MaterialTheme.typography.titleMedium)
                        Hint("Complete before ${dateTime(f.info.expiresAt.toLong())}")
                    }
                }
            }
            else -> {
                Label("Where to keep your keys")
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Choice("On a token", Glyph.TOKEN, onToken, Modifier.weight(1f)) { onToken = true }
                    Choice("On this phone", Glyph.PHONE, !onToken, Modifier.weight(1f)) { onToken = false }
                }
                if (onToken) {
                    TokenPanel(model)
                    PinField(pin) { pin = it }
                    Hint("Your keys are made on the token and never leave it. Keep it connected until the inbox opens.")
                } else {
                    Field("Passphrase", passphrase, password = true) { passphrase = it }
                    Field(
                        "Repeat passphrase", repeat, password = true,
                        error = "does not match".takeIf { repeat.isNotEmpty() && repeat != passphrase },
                    ) { repeat = it }
                    Hint("Your keys are kept on this phone, encrypted under the passphrase. The app asks for it every time it opens.")
                }
                if (model.busy) {
                    Card(gap = 8.dp) {
                        FactRow("Create keys") { if (model.enrolStep > 0) Chip("Done", Tone.GOOD) else Chip("Running", Tone.ATTENTION) }
                        FactRow("Send request") { if (model.enrolStep > 0) Chip("Sending", Tone.ATTENTION) else Chip("Pending") }
                    }
                }
            }
        }
    }
}

/** One of two choices, the chosen one outlined in the accent colour. */
@Composable
private fun Choice(text: String, glyph: Glyph, on: Boolean, modifier: Modifier, onClick: () -> Unit) {
    val shape = RoundedCornerShape(14.dp)
    Column(
        modifier.height(84.dp).background(if (on) C.accentTint else C.surface, shape)
            .border(if (on) 2.dp else 1.dp, if (on) C.accent else C.border, shape)
            .tap(shape, role = Role.RadioButton, onClick = onClick).semantics { selected = on },
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(6.dp, Alignment.CenterVertically),
    ) {
        GlyphIcon(glyph, if (on) C.accent else C.ink, 22.dp)
        Text(text, color = if (on) C.accent else C.ink, style = MaterialTheme.typography.labelLarge)
    }
}

/** "2 min ago", refreshed while shown. */
@Composable
fun ago(seconds: Long): String {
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

/** The top bar of an identity that is not open for mail: its name, where it stands, and Close. */
@Composable
private fun StatusTop(name: String, status: String, tone: Tone, close: () -> Unit) = Row(
    Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp),
) {
    Avatar(name, 36.dp)
    Text(name, Modifier.weight(1f), style = MaterialTheme.typography.titleMedium, maxLines = 1)
    Chip(status, tone)
    Link("Close", onClick = close)
}

/** The open enrolment, waiting for the CA; what the app does on its own runs at each check. */
@Composable
fun WaitingScreen(model: UserModel) {
    val e = model.enrolment ?: return
    val p = model.enrolSaved ?: e.pending
    LaunchedEffect(e) {
        while (true) {
            delay(60_000)
            model.checkEnrolment(quiet = true)
        }
    }
    val approved = p.approvedAt
    Screen(
        background = C.window,
        top = { StatusTop(p.displayName, "Enrolment pending", Tone.ATTENTION) { model.close() } },
    ) {
        Title("Waiting for your CA", "Complete before ${dateTime(p.expiresAt)}")
        ErrorBanner(model)
        Card(gap = 8.dp) {
            FactRow("Request sent") {
                val at = p.requestedAt
                if (at != null) Text(dateTime(at), color = C.ink2, style = MaterialTheme.typography.bodyMedium) else Chip("Not sent yet", Tone.ATTENTION)
            }
            FactRow("CA review") {
                if (approved != null) Text("Approved ${short(approved)}", color = C.ink2, style = MaterialTheme.typography.bodyMedium)
                else Chip("In progress", Tone.ATTENTION)
            }
            FactRow("Key check") { if (approved != null) Chip("Running", Tone.ATTENTION) else Chip("Automatic") }
            FactRow("Certificates") { Chip("Pending") }
        }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Secondary("Check now", enabled = !model.busy, icon = Glyph.REFRESH, modifier = Modifier.weight(1f)) { model.checkEnrolment() }
            model.enrolCheckedAt?.let { Text("Checked ${ago(it)}", Modifier.weight(1f), color = C.ink2, style = MaterialTheme.typography.bodySmall) }
        }
        Hint(
            (if (e.token != null) "Keep your token connected: the app answers the key check on its own. " else "The app answers the key check on its own. ") +
                "You can close the app; it continues when you open the identity again.",
        )
    }
}

/** An enrolment that ended without certificates; the keys are gone. */
@Composable
fun EndedScreen(model: UserModel, again: () -> Unit) {
    val ended = model.ended ?: return
    val reason = ended.reason
    Screen(
        background = C.window,
        top = {
            StatusTop(ended.displayName, if (reason != null) "Rejected" else "Expired", if (reason != null) Tone.BAD else Tone.NEUTRAL) {
                model.ended = null
            }
        },
        bottom = {
            Primary("Start again") {
                model.ended = null
                again()
            }
        },
    ) {
        if (reason != null) {
            Title("Your CA rejected the enrolment")
            Card { Item("Reason", reason) }
            Hint("Your keys were deleted. Contact your CA for a new invitation.")
        } else {
            Title("The invitation expired")
            Hint("Your keys were deleted. Ask your CA for a new invitation.")
        }
    }
}
