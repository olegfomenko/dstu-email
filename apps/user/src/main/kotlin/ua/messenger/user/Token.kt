package ua.messenger.user

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import ua.messenger.protocol.TokenInfo
import ua.messenger.protocol.tokens

/** The token's PKCS #11 library: beside libprotocol in a packaged app, else the vendored one. */
val SISP11: String = System.getProperty("compose.application.resources.dir")?.let { File(it, "libsisp11.dylib").path }
    ?: System.getProperty("sisp11.path") ?: "libsisp11.dylib"

/**
 * Held around every use of [SISP11] that loads the library: two at once (the token check polling
 * while an identity opens) would finalize it under the other.
 */
val TOKEN_LOCK = Any()

/** What a token call failed with, in the words the user needs; anything else as it came. */
fun tokenMessage(e: Exception): String {
    val text = e.message ?: e.toString()
    return when {
        "PIN is incorrect" in text -> "wrong PIN"
        "is “locked”" in text -> "the token is locked; contact your CA, as re-enrolment gives you a new UserID"
        "already been initialized" in text -> "the token is open in another window"
        else -> text
    }
}

/** The token PIN, with what to do when it is forgotten unless `help` is off. */
@Composable
fun PinField(pin: String, help: Boolean = true, onChange: (String) -> Unit) {
    var forgot by remember { mutableStateOf(false) }
    Row(verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Field("Token PIN", pin, Modifier.width(300.dp), password = true, onChange = onChange)
        if (help) Quiet("Forgot the PIN?") { forgot = true }
    }
    if (forgot) {
        Banner("Contact your CA. Re-enrolment gives you a new UserID.", Tone.NEUTRAL, onDismiss = { forgot = false })
    }
}

/**
 * What is plugged in, as a banner, with the PIN warnings the token reports; the token when it is
 * the one DIAMOND 2000 an identity needs and its PIN is not locked.
 */
@Composable
fun TokenStatus(model: UserModel): TokenInfo? {
    var found by remember { mutableStateOf<Result<List<TokenInfo>>?>(null) }
    // the library is free only while no identity in this app holds the token
    LaunchedEffect(Unit) {
        while (true) {
            if (!model.busy) found = runCatching { withContext(Dispatchers.IO) { synchronized(TOKEN_LOCK) { tokens(SISP11) } } }
            delay(1_500)
        }
    }
    val list = found?.getOrNull()
    val one = list?.singleOrNull()?.takeIf { it.model == "DIAMOND 2000" }
    when {
        model.busy -> Banner("Token in use: keep it plugged in.", Tone.NEUTRAL)
        found == null -> Hint("Looking for tokens…")
        list == null -> {
            val error = found?.exceptionOrNull()
            Banner(if (error is Exception) tokenMessage(error).replaceFirstChar { it.uppercase() } else "$error", Tone.ATTENTION)
        }
        list.isEmpty() -> Banner("No token plugged in. Plug in your DIAMOND 2000.", Tone.NEUTRAL)
        list.size > 1 -> Banner("${list.size} tokens plugged in. Leave only your token plugged in.", Tone.ATTENTION)
        one == null -> Banner("Not a DIAMOND 2000: found ${list[0].model}, serial ${list[0].serial}.", Tone.ATTENTION)
        one.pinLocked -> Banner("Token locked, serial ${one.serial}. Contact your CA. Re-enrolment gives you a new UserID.", Tone.BAD)
        else -> {
            Banner("Token ready · ${one.model} · serial ${one.serial} · label ${one.label}", Tone.GOOD)
            if (one.pinFinalTry) {
                Banner("Final try. The next wrong PIN locks the token, and then only the CA can help.", Tone.BAD)
            } else if (one.pinCountLow) {
                Banner("Few PIN attempts remain before the token locks.", Tone.ATTENTION)
            }
        }
    }
    return one?.takeIf { !it.pinLocked && !model.busy }
}
