package ua.messenger.android

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import java.io.File
import java.util.UUID
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import ua.messenger.protocol.TokenInfo
import ua.messenger.protocol.certificateInfo
import ua.messenger.protocol.tokens
import ua.messenger.protocol.userIdText

private val ZONE: ZoneId = ZoneId.systemDefault()
private val FULL: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZONE)
private val TIME: DateTimeFormatter = DateTimeFormatter.ofPattern("HH:mm").withZone(ZONE)
private val DAY: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZONE)

/** A moment, in the user's time zone. */
fun dateTime(seconds: Long): String = FULL.format(Instant.ofEpochSecond(seconds))

/** A day, in the user's time zone. */
fun day(seconds: Long): String = DAY.format(Instant.ofEpochSecond(seconds))

/** The time for today, else the date. */
fun short(seconds: Long): String {
    val t = Instant.ofEpochSecond(seconds)
    return if (t.atZone(ZONE).toLocalDate() == LocalDate.now(ZONE)) TIME.format(t) else DAY.format(t)
}

/** Where the app keeps its identities: a folder each, in its private storage. */
private fun identitiesRoot(context: Context) = File(context.filesDir, "identities")

/**
 * The identities on this phone, oldest first. A folder that a failed or ended enrolment left
 * empty goes; the single folder of the first version moves in.
 */
private fun identities(context: Context): List<File> {
    val root = identitiesRoot(context).apply { mkdirs() }
    val first = File(context.filesDir, "identity")
    if (first.isDirectory && !isNewIdentityFolder(first)) first.renameTo(File(root, UUID.randomUUID().toString()))
    return root.listFiles { f -> f.isDirectory }.orEmpty()
        .filter { d -> !isNewIdentityFolder(d).also { empty -> if (empty) d.deleteRecursively() } }
        .sortedBy { it.lastModified() }
}

/** The folder for a new identity; it is made when the keys are. */
private fun newIdentityDir(context: Context) = File(identitiesRoot(context), UUID.randomUUID().toString())

/** A document the user picked, copied into the app's cache under its own name. */
fun copyToCache(context: Context, uri: Uri, folder: String): File {
    val name = context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
        if (c.moveToFirst()) c.getString(0) else null
    }?.replace(Regex("[^A-Za-z0-9._ -]"), "_")?.take(100) ?: "file"
    val dir = File(context.cacheDir, folder).apply { mkdirs() }
    val file = File(dir, name)
    context.contentResolver.openInputStream(uri)?.use { input -> file.outputStream().use { input.copyTo(it) } }
        ?: error("cannot read $name")
    return file
}

/** The screens before an identity is open: the list, a new identity, or one to open. */
private sealed interface Start {
    data object Choose : Start
    class New(val dir: File) : Start
    class Open(val dir: File) : Start
}

@Composable
fun App() {
    val scope = rememberCoroutineScope()
    val model = remember { UserModel(scope) }
    val context = LocalContext.current
    DisposableEffect(model) {
        Usb.onDetached = { model.tokenRemoved() }
        onDispose { model.dispose() }
    }
    var start by remember { mutableStateOf<Start>(Start.Choose) }
    val closed = model.service == null && model.enrolment == null
    LaunchedEffect(closed) { if (closed) start = Start.Choose }
    val message = model.message
    LaunchedEffect(message) {
        if (message != null && !isError(message)) {
            delay(4_000)
            if (model.message == message) model.message = null
        }
    }

    AppTheme {
        // any key or touch keeps the identity from locking (5.5.3)
        val input = Modifier.onPreviewKeyEvent { model.touched(); false }.pointerInput(model) {
            awaitPointerEventScope {
                while (true) {
                    awaitPointerEvent(PointerEventPass.Initial)
                    model.touched()
                }
            }
        }
        Box(Modifier.fillMaxSize().background(Color.White).then(input)) {
            val locked = model.locked
            val screen: Any = when {
                model.service != null -> "open"
                model.enrolment != null -> "waiting"
                locked != null -> locked
                model.ended != null -> "ended"
                else -> start
            }
            Screens(screen) { s ->
                when (s) {
                    "open" -> Workspace(model)
                    "waiting" -> WaitingScreen(model)
                    "ended" -> EndedScreen(model) { start = Start.New(newIdentityDir(context)) }
                    is Start.New -> NewIdentityScreen(model, s.dir) { start = Start.Choose }
                    is Start.Open -> UnlockScreen(model, s.dir, null) { start = Start.Choose }
                    is Locked -> UnlockScreen(model, s.dir, s.why) { model.locked = null }
                    else -> StartScreen(model, open = { start = Start.Open(it) }) { start = Start.New(newIdentityDir(context)) }
                }
            }
            if (message != null && !isError(message)) {
                Text(
                    message,
                    // above the bottom tabs and the screens' bottom buttons
                    Modifier.align(Alignment.BottomCenter).navigationBarsPadding().padding(start = 16.dp, end = 16.dp, bottom = 96.dp).fillMaxWidth()
                        .background(C.ink, RoundedCornerShape(12.dp)).padding(14.dp),
                    color = Color.White, style = MaterialTheme.typography.bodyMedium,
                )
            }
        }
    }
}

/** An error from the model, at the top of the content until dismissed. */
@Composable
fun ErrorBanner(model: UserModel) {
    model.message?.takeIf { isError(it) }?.let { Banner(it, Tone.BAD) { model.message = null } }
}

@Composable
private fun StartScreen(model: UserModel, open: (File) -> Unit, new: () -> Unit) {
    val context = LocalContext.current
    val list = remember(model.service, model.enrolment, model.ended) { identities(context).map { it to summary(it) } }
    Column(Modifier.fillMaxSize().background(C.window).statusBarsPadding().navigationBarsPadding().padding(20.dp)) {
        Column(
            Modifier.weight(1f).fillMaxWidth().verticalScroll(rememberScrollState()),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp, if (list.isEmpty()) Alignment.CenterVertically else Alignment.Top),
        ) {
            Box(Modifier.padding(top = if (list.isEmpty()) 0.dp else 32.dp).size(72.dp).background(C.accent, RoundedCornerShape(16.dp)), contentAlignment = Alignment.Center) {
                GlyphIcon(Glyph.INBOX, Color.White, 36.dp)
            }
            Text("UA Messenger", style = MaterialTheme.typography.headlineSmall)
            if (list.isEmpty()) {
                Text(
                    "Encrypted, signed mail inside your organisation.", color = C.ink2,
                    style = MaterialTheme.typography.bodyLarge, textAlign = TextAlign.Center,
                )
            } else {
                Column(Modifier.fillMaxWidth().padding(top = 8.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    SectionLabel("Identities on this phone")
                    list.forEach { (dir, s) -> IdentityCard(s) { open(dir) } }
                }
            }
        }
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Primary("New identity", icon = Glyph.PLUS, onClick = new)
            Text(
                "A new identity needs the server file and a one-time code from your CA.",
                Modifier.fillMaxWidth().padding(top = 6.dp, bottom = 8.dp), color = C.ink2,
                style = MaterialTheme.typography.bodySmall, textAlign = TextAlign.Center,
            )
        }
    }
}

/** One identity of the list: its name, where its keys are, and whether its enrolment runs. */
@Composable
private fun IdentityCard(s: Summary?, open: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().background(C.surface, RoundedCornerShape(16.dp)).border(1.dp, C.line, RoundedCornerShape(16.dp))
            .tap(RoundedCornerShape(16.dp), onClick = open).padding(14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Avatar(s?.name ?: "?")
        Column(Modifier.weight(1f)) {
            Text(s?.name ?: "Cannot be read", style = MaterialTheme.typography.labelLarge)
            Text(
                s?.let { it.token?.let { t -> "On token · $t" } ?: "On this phone" } ?: "",
                color = C.ink2, style = MaterialTheme.typography.bodySmall,
            )
        }
        if (s?.pending == true) Chip("Pending", Tone.ATTENTION)
    }
}

/** What an identity on this phone shows before it is opened. */
private class Summary(val name: String, val userId: String, val token: String?, val pending: Boolean)

private fun summary(dir: File): Summary? = runCatching {
    val token = tokenSerial(dir)
    if (isPending(dir)) {
        val p = loadPending(dir)
        Summary(p.displayName, userIdText(p.keys.userId.hexToByteArray()), token, true)
    } else {
        val p = loadProfile(dir)
        Summary(certificateInfo(p.certSig.hexToByteArray()).displayName ?: p.userId, p.userId, token, false)
    }
}.getOrNull()

/** The identity on this phone, opened with the token's PIN or its passphrase. */
@Composable
private fun UnlockScreen(model: UserModel, dir: File, why: String?, back: () -> Unit) {
    val s = remember { summary(dir) }
    var secret by remember { mutableStateOf("") }
    var removing by remember { mutableStateOf(false) }
    BackHandler(enabled = !model.busy, onBack = back)
    Screen(
        background = C.window,
        top = {
            // a locked identity is left with the system back only, as in the design
            if (why == null) RoundButton(Glyph.BACK, "Back", enabled = !model.busy, onClick = back)
            TopTitle("UA Messenger")
        },
        bottom = {
            val ready = if (s?.token != null) secret.length in 4..64 && Usb.allowed() else secret.isNotEmpty()
            Primary("Open", enabled = ready && s != null, busy = model.busy) { model.open(dir, secret) }
        },
    ) {
        Title(if (why != null) "Unlock your identity" else "Open your identity")
        why?.let { Notice(it, Glyph.LOCK) }
        ErrorBanner(model)
        if (s == null) {
            Banner("The identity on this phone cannot be read.", Tone.BAD)
            RemoveIdentity(dir, null, removing, { removing = it }, back)
            return@Screen
        }
        Card {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Avatar(s.name, 48.dp)
                Column {
                    Text(s.name, style = MaterialTheme.typography.titleMedium)
                    Text(s.token?.let { "On token · $it" } ?: "On this phone", color = C.ink2, style = MaterialTheme.typography.bodySmall)
                }
            }
            Text(grouped(s.userId), style = MONO.copy(color = C.ink2))
            if (s.pending) Row { Chip("Enrolment pending", Tone.ATTENTION) }
        }
        if (s.token != null) {
            TokenPanel(model)
            PinField(secret, help = why == null) { secret = it }
        } else {
            Field("Passphrase", secret, password = true) { secret = it }
        }
        if (why == null) RemoveIdentity(dir, s.token, removing, { removing = it }, back)
    }
}

/**
 * Removes an identity from this phone after the user confirms: its folder goes, with the keys
 * when they are in a file; a token keeps its keys.
 */
@Composable
private fun RemoveIdentity(dir: File, token: String?, confirming: Boolean, confirm: (Boolean) -> Unit, removed: () -> Unit) {
    if (!confirming) {
        Link("Remove from this phone") { confirm(true) }
        return
    }
    Banner(
        if (token != null) "Its contacts and mail leave this phone. The keys stay on your token."
        else "Its keys, contacts and mail leave this phone for good. Ask your CA to revoke it if no one will use it.",
        Tone.ATTENTION,
    )
    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Destructive("Remove", modifier = Modifier.weight(1f)) {
            dir.deleteRecursively()
            removed()
        }
        Secondary("Keep", modifier = Modifier.weight(1f)) { confirm(false) }
    }
}

/** The token PIN, with what to do when it is forgotten unless `help` is off. */
@Composable
fun PinField(pin: String, help: Boolean = true, onChange: (String) -> Unit) {
    var forgot by remember { mutableStateOf(false) }
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Field("Token PIN", pin, password = true, keyboard = androidx.compose.ui.text.input.KeyboardType.NumberPassword, onChange = onChange)
        if (help) Link("Forgot the PIN?") { forgot = true }
        if (forgot) Banner("Contact your CA. Re-enrolment gives you a new UserID.", Tone.NEUTRAL) { forgot = false }
    }
}

/**
 * The DIAMOND 2000 on USB: plugged in or not, allowed to the app or not, and once allowed its model
 * and serial number and the PIN warnings it reports.
 */
@Composable
fun TokenPanel(model: UserModel): TokenInfo? {
    var plugged by remember { mutableStateOf(Usb.device() != null) }
    var allowed by remember { mutableStateOf(Usb.allowed()) }
    var info by remember { mutableStateOf<Result<TokenInfo?>?>(null) }
    LaunchedEffect(Unit) {
        while (true) {
            plugged = Usb.device() != null
            allowed = Usb.allowed()
            if (!plugged) info = null
            delay(1_000)
        }
    }
    // read again after each attempt, for the PIN warnings; never once an identity or enrolment
    // holds the token, as this screen leaves: reading it replaces the connection that one uses
    LaunchedEffect(plugged, allowed, model.busy) {
        if (plugged && allowed && !model.busy && model.service == null && model.enrolment == null) {
            info = runCatching {
                withContext(Dispatchers.IO) {
                    synchronized(TOKEN_LOCK) {
                        Usb.open()
                        tokens(SISP11).singleOrNull()
                    }
                }
            }
        }
    }
    val token = info?.getOrNull()
    Card(gap = 10.dp, pad = 14.dp) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            val ok = token != null && token.model == DIAMOND && !token.pinLocked
            Box(
                Modifier.size(44.dp).background(if (ok) Tone.GOOD.bg else C.tint, RoundedCornerShape(12.dp)),
                contentAlignment = Alignment.Center,
            ) { GlyphIcon(Glyph.TOKEN, if (ok) Tone.GOOD.fg else C.ink2, 22.dp) }
            Column(Modifier.weight(1f)) {
                val (title, line) = when {
                    !plugged -> "No token plugged in" to "Plug in your $DIAMOND over USB."
                    !allowed -> "Token found" to "Allow UA Messenger to use it."
                    info == null -> "Reading the token…" to ""
                    info?.isFailure == true -> "The token cannot be read" to tokenMessage(info?.exceptionOrNull() as? Exception ?: Exception("unknown"))
                    token == null -> "No token found" to "Plug in only your token."
                    token.model != DIAMOND -> "Not a $DIAMOND" to "Found ${token.model}, serial ${token.serial}."
                    token.pinLocked -> "Token locked" to "Contact your CA. Re-enrolment gives you a new UserID."
                    else -> "Token ready" to "$DIAMOND · ${token.serial} · USB"
                }
                Text(title, style = MaterialTheme.typography.labelLarge)
                if (line.isNotEmpty()) Text(line, color = C.ink2, style = MaterialTheme.typography.bodySmall)
            }
        }
        if (plugged && !allowed) Secondary("Allow the token") { Usb.requestPermission() }
        if (token?.pinFinalTry == true) Banner("Final try. The next wrong PIN locks the token.", Tone.BAD)
        else if (token?.pinCountLow == true) Banner("Few PIN attempts remain before the token locks.", Tone.ATTENTION)
    }
    return token?.takeIf { it.model == DIAMOND && !it.pinLocked }
}
