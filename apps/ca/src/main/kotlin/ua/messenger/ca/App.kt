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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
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
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp
import java.io.File
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import ua.messenger.protocol.RevocationReason
import ua.messenger.protocol.TokenInfo
import ua.messenger.protocol.tokens

private val DATE: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZoneOffset.UTC)

private fun date(seconds: Long): String = DATE.format(Instant.ofEpochSecond(seconds))

private fun date(seconds: ULong): String = date(seconds.toLong())

/** A `.uaid` file; a saved one gets the extension when the name lacks it. */
private fun chooseIdentityFile(title: String, save: Boolean): File? {
    val file = choose(title, save = save) ?: return null
    return if (save && file.extension != IDENTITY_EXTENSION) File(file.path + ".$IDENTITY_EXTENSION") else file
}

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

private enum class Section { USERS, SERVER }

@Composable
private fun Workspace(model: CaModel) {
    val ca = model.ca ?: return
    var section by remember { mutableStateOf(Section.USERS) }
    var enrolling by remember { mutableStateOf(false) }
    var tokenEnrolling by remember { mutableStateOf(false) }
    var revoking by remember { mutableStateOf<IssuedUser?>(null) }
    val info = model.info
    val name = info?.subject?.removePrefix("CN=") ?: ""
    val server = model.server

    Box(Modifier.fillMaxSize()) {
        Column(Modifier.fillMaxSize()) {
            TopBar {
                Breadcrumb(null, "UA Messenger CA")
                Text("/", color = C.border)
                Text(name, Modifier.weight(1f), style = MaterialTheme.typography.labelLarge)
                Box(Modifier.clickable { section = Section.SERVER }) {
                    if (server != null) Chip("Connected · ${server.host}:${server.port}", Tone.GOOD)
                    else Chip("Not connected", Tone.NEUTRAL)
                }
                Destructive("Close CA", enabled = !model.busy) { model.close() }
            }
            Row(Modifier.fillMaxSize()) {
                Sidebar {
                    Text(name, Modifier.padding(horizontal = 12.dp), style = MaterialTheme.typography.titleMedium)
                    if (info != null) {
                        Text(
                            "valid ${date(info.notBefore)} to ${date(info.notAfter)}",
                            Modifier.padding(horizontal = 12.dp), color = C.ink2, style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    Spacer(Modifier.height(12.dp))
                    NavItem("Users", Glyph.USERS, model.issued.size, section == Section.USERS) { section = Section.USERS }
                    NavItem("Server", Glyph.SERVER, null, section == Section.SERVER) { section = Section.SERVER }
                    Spacer(Modifier.weight(1f))
                    Secondary("Back up CA…", enabled = !model.busy, modifier = Modifier.fillMaxWidth(), icon = Glyph.UPLOAD) {
                        choose("Folder for the CA backup", folder = true)?.let { model.backup(it) }
                    }
                }
                Column(Modifier.weight(1f).fillMaxSize().padding(24.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    ErrorBanner(model)
                    model.pendingCrl?.let {
                        Banner(
                            "CRL $it is signed but not applied by the server. Until it is uploaded, the revoked users " +
                                "stay listed.",
                            Tone.ATTENTION, action = "Upload CRL".takeIf { server != null && !model.busy },
                            onAction = { model.uploadCrl() },
                        )
                    }
                    when (section) {
                        Section.USERS -> if (tokenEnrolling) {
                            TokenSection(model) {
                                tokenEnrolling = false
                                model.tokenRun = null
                            }
                        } else {
                            UsersSection(
                                model, enroll = { enrolling = true }, enrollToken = { tokenEnrolling = true },
                                revoke = { revoking = it },
                            ) { section = Section.SERVER }
                        }
                        Section.SERVER -> ServerSection(model, ca)
                    }
                }
            }
        }
        if (enrolling) EnrollSheet(model) { enrolling = false }
        revoking?.let { RevokeSheet(model, it) { revoking = null } }
    }
}

/** The register: who was issued, until when, and what is known about each. */
@Composable
private fun ColumnScope.UsersSection(
    model: CaModel,
    enroll: () -> Unit,
    enrollToken: () -> Unit,
    revoke: (IssuedUser) -> Unit,
    connect: () -> Unit,
) {
    var search by remember { mutableStateOf("") }
    var menu by remember { mutableStateOf(false) }
    val clipboard = LocalClipboardManager.current
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Users", Modifier.weight(1f), style = MaterialTheme.typography.headlineSmall)
        Secondary("Upload an identity file…", enabled = !model.busy && model.server != null, icon = Glyph.UPLOAD) {
            chooseIdentityFile("Identity file to list on the server", save = false)?.let { model.uploadPair(it) }
        }
        Box {
            Primary("Enroll a user", enabled = !model.busy, icon = Glyph.PLUS) { menu = true }
            DropdownMenu(menu, onDismissRequest = { menu = false }) {
                DropdownMenuItem(
                    { Text("Into an identity file…") }, leadingIcon = { GlyphIcon(Glyph.FILE) },
                    onClick = { menu = false; enroll() },
                )
                DropdownMenuItem(
                    { Text("Onto a token…") }, leadingIcon = { GlyphIcon(Glyph.TOKEN) },
                    onClick = { menu = false; enrollToken() },
                )
            }
        }
    }
    if (model.server == null) {
        Banner("Not connected to the server: enrolments and uploads need it.", Tone.NEUTRAL, "Connect…", connect)
    }
    model.lastEnrolment?.let { e ->
        val failed = e.uploadError != null
        Banner(
            if (failed) "Enrolled ${e.displayName}, but the upload failed: ${e.uploadError}\n${e.file.absolutePath}"
            else "Enrolled ${e.displayName}; listed on the server.\n${e.file.absolutePath}",
            if (failed) Tone.ATTENTION else Tone.GOOD,
            action = "Upload again".takeIf { failed && model.server != null && !model.busy },
            onAction = { model.uploadPair(e.file) },
            onDismiss = { model.lastEnrolment = null },
        )
    }
    Field("Search users", search, placeholder = "Search by name or UserID") { search = it }
    val query = search.filter { !it.isWhitespace() }.lowercase()
    val users = model.issued.filter {
        query.isEmpty() || query in it.displayName.lowercase().filter { c -> !c.isWhitespace() } || query in it.userId
    }
    Panel(Modifier.fillMaxWidth().weight(1f)) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Box(Modifier.weight(1f)) { SectionLabel("Name") }
            Box(Modifier.weight(2.2f)) { SectionLabel("UserID") }
            Box(Modifier.width(96.dp)) { SectionLabel("Valid until") }
            Box(Modifier.width(196.dp)) { SectionLabel("Status") }
        }
        Box(Modifier.fillMaxWidth().height(1.dp).background(C.divider))
        if (users.isEmpty()) {
            Box(Modifier.fillMaxWidth().padding(24.dp)) {
                Hint(if (model.issued.isEmpty()) "No users yet. Enroll the first one." else "No user matches.")
            }
        }
        LazyColumn(Modifier.fillMaxWidth().weight(1f)) {
            items(users, key = { it.userId }) { u ->
                val ink = if (u.revoked) C.disabled else C.ink
                Row(
                    Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(u.displayName, color = ink, style = MaterialTheme.typography.labelLarge)
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Chip(if (u.token != null) "Token" else "File", Tone.NEUTRAL)
                            u.token?.let { Text(it, color = C.ink2, style = MONO) }
                        }
                    }
                    Row(Modifier.weight(2.2f), verticalAlignment = Alignment.CenterVertically) {
                        SelectionContainer(Modifier.weight(1f)) { Text(grouped(u.userId), color = ink, style = MONO) }
                        Quiet("Copy", icon = Glyph.COPY) { clipboard.setText(AnnotatedString(u.userId)) }
                    }
                    Text(date(u.notAfter), Modifier.width(96.dp), color = ink, style = MaterialTheme.typography.bodySmall)
                    Row(Modifier.width(196.dp), verticalAlignment = Alignment.CenterVertically) {
                        Box(Modifier.weight(1f)) { status(model, u).let { (text, tone) -> Chip(text, tone) } }
                        if (!u.revoked) Destructive("Revoke", enabled = !model.busy) { revoke(u) }
                    }
                }
                Box(Modifier.fillMaxWidth().height(1.dp).background(C.sidebar))
            }
        }
    }
}

/** What the register knows: revoked, expired, a failed upload of the last enrolment, validity. */
private fun status(model: CaModel, u: IssuedUser): Pair<String, Tone> {
    val days = (u.notAfter - Instant.now().epochSecond) / 86_400
    val e = model.lastEnrolment
    return when {
        u.revoked -> "Revoked" to Tone.BAD
        days < 0 -> "Expired" to Tone.BAD
        e?.userId == u.userId && e.uploadError != null -> "Not uploaded" to Tone.ATTENTION
        days < 30 -> "Expires in $days d" to Tone.ATTENTION
        else -> "Issued" to Tone.NEUTRAL
    }
}

/** 5.3.2 for a new user: the identity file, then the upload of its pair. */
@Composable
private fun EnrollSheet(model: CaModel, close: () -> Unit) {
    var displayName by remember { mutableStateOf("") }
    var days by remember { mutableStateOf("730") }
    var passphrase by remember { mutableStateOf<String?>(null) }

    Sheet("Enroll into an identity file", onClose = { if (!model.busy) close() }) {
        if (model.server == null) Banner("Connect to the server first, in Server.", Tone.ATTENTION)
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Field("Display name", displayName, Modifier.weight(2f)) { displayName = it }
            Field("Validity, days", days, Modifier.weight(1f)) { days = it }
        }
        NewPassphrase("Passphrase for the user") { passphrase = it }
        Hint(
            "The user types this passphrase to open the identity; agree on it in person, apart from the file. The " +
                "pair is uploaded to the server right after the file is written.",
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            val d = days.toIntOrNull()?.takeIf { it > 0 }
            val p = passphrase
            Primary(
                "Enroll and save file…",
                enabled = displayName.isNotBlank() && d != null && p != null && model.server != null,
                busy = model.busy,
            ) {
                if (d != null && p != null) {
                    chooseIdentityFile("Save the identity file", save = true)?.let {
                        model.enroll(it, p, displayName.trim(), d, close)
                    }
                }
            }
            Quiet("Cancel", enabled = !model.busy, onClick = close)
        }
    }
}

/** A PIN typed twice; `null` until both match and have the 4 to 64 characters a token takes. */
@Composable
private fun NewPin(label: String, modifier: Modifier, onChange: (String?) -> Unit) {
    var first by remember { mutableStateOf("") }
    var second by remember { mutableStateOf("") }
    fun report() = onChange(first.takeIf { it.length in 4..64 && it == second })
    Field(label, first, modifier, password = true, error = "4 to 64 characters".takeIf { first.isNotEmpty() && first.length !in 4..64 }) {
        first = it
        report()
    }
    Field("Repeat ${label.replaceFirstChar { it.lowercase() }}", second, modifier, password = true,
        error = "does not match".takeIf { second.isNotEmpty() && second != first }) {
        second = it
        report()
    }
}

/** What is plugged in, as a banner; the token when it is the one DIAMOND 2000 enrolment needs. */
@Composable
private fun TokenStatus(model: CaModel): TokenInfo? {
    var found by remember { mutableStateOf<Result<List<TokenInfo>>?>(null) }
    // the library is free only while no enrolment holds the token
    LaunchedEffect(Unit) {
        while (true) {
            if (!model.busy) found = runCatching { withContext(Dispatchers.IO) { synchronized(TOKEN_LOCK) { tokens(SISP11) } } }
            delay(1_500)
        }
    }
    val list = found?.getOrNull()
    val token = list?.singleOrNull()?.takeIf { it.model == "DIAMOND 2000" }
    when {
        model.busy -> Banner("Token in use: keep it plugged in.", Tone.NEUTRAL)
        found == null -> Hint("Looking for tokens…")
        list == null -> Banner("Reading tokens failed: ${found?.exceptionOrNull()?.message}", Tone.BAD)
        list.isEmpty() -> Banner("No token plugged in. Plug in the user's DIAMOND 2000.", Tone.NEUTRAL)
        list.size > 1 -> Banner("${list.size} tokens plugged in. Leave only the user's token plugged in.", Tone.ATTENTION)
        token == null -> Banner("Not a DIAMOND 2000: found ${list[0].model}, serial ${list[0].serial}.", Tone.ATTENTION)
        else -> Banner("Token ready · ${token.model} · serial ${token.serial} · label ${token.label}", Tone.GOOD)
    }
    return token
}

/** 5.3.2 onto a token: the token check, the form, then the steps and how the enrolment ended. */
@Composable
private fun TokenSection(model: CaModel, close: () -> Unit) {
    var displayName by remember { mutableStateOf("") }
    var days by remember { mutableStateOf("730") }
    var soPin by remember { mutableStateOf("") }
    var newSoPin by remember { mutableStateOf<String?>(null) }
    var pin by remember { mutableStateOf<String?>(null) }
    var wipe by remember { mutableStateOf(false) }
    val run = model.tokenRun

    Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Users", Modifier.clickable { if (!model.busy) close() }, color = C.ink2, style = MaterialTheme.typography.headlineSmall)
            Text("/", color = C.border, style = MaterialTheme.typography.headlineSmall)
            Text("Enroll onto a token", style = MaterialTheme.typography.headlineSmall)
        }
        val token = TokenStatus(model)
        if (model.server == null) Banner("Connect to the server first, in Server.", Tone.ATTENTION)
        if (run == null) {
            Panel(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Field("Display name", displayName, Modifier.weight(2f)) { displayName = it }
                        Field("Validity, days", days, Modifier.weight(1f)) { days = it }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Field("Current SO PIN", soPin, Modifier.weight(1f), password = true, placeholder = "000000 on a new token") { soPin = it }
                        NewPin("New SO PIN", Modifier.weight(1f)) { newSoPin = it }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        NewPin("User PIN", Modifier.weight(1f)) { pin = it }
                        Spacer(Modifier.weight(1f))
                    }
                    Banner(
                        "Enrolment erases everything on the token, including other applications' certificates such as a " +
                            "qualified electronic signature.",
                        Tone.BAD,
                    )
                    Row(Modifier.clickable { wipe = !wipe }, verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(wipe, { wipe = it })
                        Text("I understand that everything on the token will be erased")
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        val d = days.toIntOrNull()?.takeIf { it > 0 }
                        val so = newSoPin
                        val p = pin
                        Primary(
                            "Enroll onto token",
                            enabled = token != null && model.server != null && displayName.isNotBlank() && d != null &&
                                soPin.isNotEmpty() && so != null && p != null && wipe,
                            busy = model.busy,
                            icon = Glyph.TOKEN,
                        ) {
                            if (d != null && so != null && p != null) {
                                chooseIdentityFile("Save the handover file", save = true)?.let {
                                    model.enrollToken(it, soPin, so, p, displayName.trim(), d)
                                }
                            }
                        }
                        Quiet("Cancel", enabled = !model.busy, onClick = close)
                    }
                }
            }
        } else {
            TokenSteps(model, run, close)
        }
    }
}

/** The steps of a token enrolment as they run, and the result or the step that stopped it. */
@Composable
private fun TokenSteps(model: CaModel, run: TokenRun, close: () -> Unit) {
    val e = model.lastEnrolment?.takeIf { run.done }
    val uploadFailed = e?.uploadError != null
    Panel(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Enrolling ${run.displayName}", Modifier.weight(1f), style = MaterialTheme.typography.titleMedium)
                Hint(
                    when {
                        run.error != null -> "Stopped at step ${run.step + 1}"
                        e == null -> "Step ${run.step + 1} of ${TOKEN_STEPS.size}"
                        uploadFailed -> "${TOKEN_STEPS.size - 1} of ${TOKEN_STEPS.size} done"
                        else -> "${TOKEN_STEPS.size} of ${TOKEN_STEPS.size} done"
                    },
                )
            }
            TOKEN_STEPS.forEachIndexed { i, name ->
                val last = i == TOKEN_STEPS.lastIndex
                val (text, tone) = when {
                    e != null && last && uploadFailed -> "Failed" to Tone.BAD
                    e != null || i < run.step -> "Done" to Tone.GOOD
                    i > run.step -> (if (run.error != null) "Not run" else "Pending") to Tone.NEUTRAL
                    run.error != null -> "Failed" to Tone.BAD
                    else -> "Running" to Tone.ATTENTION
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(name, Modifier.weight(1f))
                    Chip(text, tone)
                }
            }
        }
    }
    val error = run.error
    if (error != null) {
        Banner("${TOKEN_STEPS[run.step]} failed: $error", Tone.BAD)
        Hint("If the PINs were already set, the new SO PIN is now the current one.")
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Primary("Start again") { model.tokenRun = null }
            Quiet("Back to Users", onClick = close)
        }
    } else if (e != null) {
        Panel(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    if (uploadFailed) "Enrolled ${e.displayName} onto a token, but the upload failed"
                    else "Enrolled ${e.displayName} onto a token",
                    style = MaterialTheme.typography.titleMedium,
                )
                if (uploadFailed) Banner("Upload failed: ${e.uploadError}", Tone.ATTENTION) else Chip("Listed on the server", Tone.GOOD)
                Label("UserID")
                SelectionContainer { Text(grouped(e.userId), style = MONO) }
                Label("Token serial")
                Text(e.token ?: "", style = MONO)
                Label("Handover file")
                SelectionContainer { Text(e.file.absolutePath, style = MONO) }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (uploadFailed) {
                        Primary("Upload again", enabled = model.server != null, busy = model.busy) { model.uploadPair(e.file) }
                    }
                    Secondary("Done", enabled = !model.busy, onClick = close)
                }
            }
        }
    }
}

private fun RevocationReason.label() = name.lowercase().replace('_', ' ').replaceFirstChar { it.uppercase() }

/** 5.4 for one user: the reason, then the CRL signed and uploaded in one step. */
@Composable
private fun RevokeSheet(model: CaModel, user: IssuedUser, close: () -> Unit) {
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

@Composable
private fun ServerSection(model: CaModel, ca: CaService) {
    val current = model.server
    var host by remember(current) { mutableStateOf(current?.host ?: ca.state.serverName) }
    var port by remember(current) { mutableStateOf(current?.port?.toString() ?: "8443") }

    Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Text("Server", style = MaterialTheme.typography.headlineSmall)
        Panel(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Server files", Modifier.weight(1f), style = MaterialTheme.typography.titleMedium)
                    Secondary("Export…", enabled = !model.busy, icon = Glyph.SAVE) {
                        choose("Folder for the server files", folder = true)?.let { model.exportServerFiles(it) }
                    }
                }
                Hint(
                    "ca_root.der, tls-cert.pem and tls-key.pem for ${ca.state.serverName}: put them into the " +
                        "server's env/ and start it, then connect.",
                )
            }
        }
        Panel(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Connection", Modifier.weight(1f), style = MaterialTheme.typography.titleMedium)
                    if (current != null) Chip("Connected", Tone.GOOD) else Chip("Not connected", Tone.NEUTRAL)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Field("Host", host, Modifier.weight(3f), mono = true) { host = it }
                    Field("Port", port, Modifier.weight(1f), mono = true) { port = it }
                }
                Hint("The server's TLS certificate is pinned.")
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    val p = port.toIntOrNull()?.takeIf { it in 1..65535 }
                    Primary(if (current == null) "Connect" else "Reconnect", enabled = host.isNotBlank() && p != null, busy = model.busy) {
                        p?.let { model.connect(host.trim(), it) }
                    }
                    Quiet("Unset", enabled = !model.busy && current != null) { model.disconnect() }
                }
            }
        }
        model.lastCrl?.let {
            Panel(Modifier.fillMaxWidth()) {
                Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Column(Modifier.weight(1f)) {
                        Text("Revocation list", style = MaterialTheme.typography.titleMedium)
                        Hint("CRL ${ca.state.crlNumber}" + if (model.pendingCrl == null) ", applied by the server" else ", not uploaded")
                    }
                    Secondary("Upload CRL", enabled = !model.busy && current != null, icon = Glyph.UPLOAD) { model.uploadCrl() }
                    Secondary("Save CRL…", enabled = !model.busy, icon = Glyph.SAVE) {
                        choose("Save CRL (DER)", save = true, name = "crl.der")?.let { f -> model.saveCrl(f) }
                    }
                }
            }
        }
    }
}
