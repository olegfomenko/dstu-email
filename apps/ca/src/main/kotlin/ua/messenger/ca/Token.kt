package ua.messenger.ca

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import ua.messenger.protocol.TokenInfo
import ua.messenger.protocol.tokens

/** A PIN typed twice; `null` until both match and have the 4 to 64 characters a token takes. */
@Composable
private fun NewPin(label: String, hint: String?, onChange: (String?) -> Unit) {
    var first by remember { mutableStateOf("") }
    var second by remember { mutableStateOf("") }
    fun report() = onChange(first.takeIf { it.length in 4..64 && it == second })
    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Field(label, first, password = true, error = "4 to 64 characters".takeIf { first.isNotEmpty() && first.length !in 4..64 }) {
                first = it
                report()
            }
            hint?.let { Hint(it) }
        }
        Field("Repeat", second, Modifier.weight(1f), password = true, error = "PINs do not match".takeIf { second.isNotEmpty() && second != first }) {
            second = it
            report()
        }
    }
}

/** What is plugged in; the token when it is the one DIAMOND 2000 the initialization needs. */
@Composable
private fun TokenPanel(model: CaModel): TokenInfo? {
    var found by remember { mutableStateOf<Result<List<TokenInfo>>?>(null) }
    // the library is free only while no initialization holds the token
    LaunchedEffect(Unit) {
        while (true) {
            if (!model.busy) found = runCatching { withContext(Dispatchers.IO) { synchronized(TOKEN_LOCK) { tokens(SISP11) } } }
            delay(1_500)
        }
    }
    val list = found?.getOrNull()
    val token = list?.singleOrNull()?.takeIf { it.model == DIAMOND }
    Panel(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            when {
                model.busy -> Chip("Token in use · Keep it plugged in.", Tone.NEUTRAL)
                found == null -> Hint("Looking for tokens…")
                list == null -> Chip("Reading tokens failed · ${found?.exceptionOrNull()?.message}", Tone.BAD)
                list.isEmpty() -> Chip("No token plugged in · Plug in the person's $DIAMOND.", Tone.NEUTRAL)
                list.size > 1 -> Chip("${list.size} tokens plugged in · Leave only the user's token plugged in.", Tone.ATTENTION)
                token == null -> Chip("Not a $DIAMOND · Found ${list[0].model}, serial ${list[0].serial}.", Tone.ATTENTION)
                else -> {
                    Chip("Token ready", Tone.GOOD)
                    TokenDetails(token)
                }
            }
        }
    }
    return token
}

/** What the token says of itself: model, serial number, label. */
@Composable
private fun TokenDetails(token: TokenInfo) {
    Row(horizontalArrangement = Arrangement.spacedBy(32.dp)) {
        listOf("Model" to token.model, "Serial" to token.serial, "Label" to token.label).forEach { (name, value) ->
            Column {
                SectionLabel(name)
                Text(value, style = MONO)
            }
        }
    }
}

/** 5.2.2: the token found, the SO PIN replaced and the user PIN set, which wipes the token. */
@Composable
fun TokenSection(model: CaModel, invite: () -> Unit, close: () -> Unit) {
    // a new form after Start again
    var attempt by remember { mutableIntStateOf(0) }
    Column(Modifier.verticalScroll(rememberScrollState()).widthIn(max = 720.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Breadcrumb("Users", "Initialize a token", onBack = { if (!model.busy) close() })
        }
        val run = model.tokenRun
        if (run == null) key(attempt) { TokenForm(model, close) } else TokenSteps(model, run, invite, close) {
            model.tokenRun = null
            attempt++
        }
    }
}

/** The PINs and the wipe confirmation; Initialize once the one DIAMOND 2000 is ready. */
@Composable
private fun TokenForm(model: CaModel, close: () -> Unit) {
    var soPin by remember { mutableStateOf("") }
    var newSoPin by remember { mutableStateOf<String?>(null) }
    var pin by remember { mutableStateOf<String?>(null) }
    var wipe by remember { mutableStateOf(false) }
    val token = TokenPanel(model)
    Field("Current SO PIN", soPin, password = true, placeholder = "000000 on a new token") { soPin = it }
    NewPin("New SO PIN", "4 to 64 characters") { newSoPin = it }
    NewPin("User PIN", "The person types their PIN") { pin = it }
    Banner(
        "Initializing erases everything on the token, including other applications' certificates such as a " +
            "qualified electronic signature.",
        Tone.BAD,
    )
    Row(Modifier.clickable { wipe = !wipe }, verticalAlignment = Alignment.CenterVertically) {
        Checkbox(wipe, { wipe = it })
        Text("I understand that everything on the token will be erased")
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        val so = newSoPin
        val user = pin
        Primary("Initialize token", enabled = token != null && soPin.isNotEmpty() && so != null && user != null && wipe, busy = model.busy) {
            if (so != null && user != null) model.initToken(soPin, so, user)
        }
        Quiet("Cancel", enabled = !model.busy, onClick = close)
    }
}

/** The heading of a run: where it is, where it stopped, or done. */
private fun TokenRun.title() = when {
    done -> "${TOKEN_STEPS.size} of ${TOKEN_STEPS.size} done"
    error != null -> "Stopped at step ${step + 1}"
    else -> "Initializing the token · Step ${step + 1} of ${TOKEN_STEPS.size}"
}

/** The chip of step `i` in a run. */
private fun TokenRun.chip(i: Int): Pair<String, Tone> = when {
    done || i < step -> "Done" to Tone.GOOD
    i > step -> "Pending" to Tone.NEUTRAL
    error != null -> "Failed" to Tone.BAD
    else -> "Running" to Tone.ATTENTION
}

/** The steps of a run, then what follows it: invite the person, or start again. */
@Composable
private fun TokenSteps(model: CaModel, run: TokenRun, invite: () -> Unit, close: () -> Unit, again: () -> Unit) {
    Panel(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(run.title(), style = MaterialTheme.typography.titleMedium)
            TOKEN_STEPS.forEachIndexed { i, step ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(step, Modifier.weight(1f))
                    val (text, tone) = run.chip(i)
                    Chip(text, tone)
                }
            }
        }
    }

    when {
        run.done -> {
            val t = run.token
            Banner("Token ready · ${t?.model ?: DIAMOND} · serial ${t?.serial ?: ""}", Tone.GOOD)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Primary("Invite this person", icon = Glyph.PLUS, onClick = invite)
                Quiet("Done", onClick = close)
            }
        }
        run.error != null -> {
            Banner("${TOKEN_STEPS[run.step]} failed · ${run.error}", Tone.BAD)
            if (run.step >= 2) Hint("The new SO PIN is now the current one.")
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Primary("Start again", enabled = !model.busy, onClick = again)
                Quiet("Back to Users", enabled = !model.busy, onClick = close)
            }
        }
    }
}
