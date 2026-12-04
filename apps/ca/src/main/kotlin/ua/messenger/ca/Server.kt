package ua.messenger.ca

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

@Composable
fun ServerSection(model: CaModel, ca: CaService) {
    Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Text("Server", style = MaterialTheme.typography.headlineSmall)
        ConnectionPanel(model, ca)
        ActionPanel("Server files", "ca_root.der, tls-cert.pem and tls-key.pem for ${ca.state.serverName}, for the server's env/.") {
            Secondary("Export…", enabled = !model.busy, icon = Glyph.SAVE) {
                choose("Folder for the server files", folder = true)?.let { model.exportServerFiles(it) }
            }
        }
        if (model.lastCrl != null) {
            ActionPanel("Revocation list", crlStatus(model, ca.state)) {
                Secondary("Upload again", enabled = !model.busy && model.server != null, icon = Glyph.UPLOAD) { model.uploadCrl() }
                Secondary("Save CRL…", enabled = !model.busy, icon = Glyph.SAVE) {
                    choose("Save CRL (DER)", save = true, name = "crl.der")?.let { model.saveCrl(it) }
                }
            }
        }
        UserServerFilePanel(model, ca)
    }
}

/** A panel with a title, a line under it, and its buttons on the right. */
@Composable
private fun ActionPanel(title: String, hint: String, buttons: @Composable RowScope.() -> Unit) {
    Panel(Modifier.fillMaxWidth()) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Column(Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.titleMedium)
                Hint(hint)
            }
            buttons()
        }
    }
}

/** Where the last CRL stands, with how many users are revoked. */
private fun crlStatus(model: CaModel, state: CaState): String {
    val revoked = "${model.issued.count { it.revoked }} revoked"
    val uploadedAt = state.crlUploadedAt
    return when {
        model.pendingCrl != null -> "CRL ${state.crlNumber} not uploaded · $revoked"
        uploadedAt != null -> "Uploaded ${dateTime(uploadedAt)} · $revoked"
        else -> "CRL ${state.crlNumber}, applied by the server · $revoked"
    }
}

/** The server's address, pinned by its TLS certificate: Connect, Reconnect, Disconnect. */
@Composable
private fun ConnectionPanel(model: CaModel, ca: CaService) {
    val current = model.server
    var host by remember(current) { mutableStateOf(current?.host ?: ca.state.serverName) }
    var port by remember(current) { mutableStateOf(current?.port?.toString() ?: "8443") }
    Panel(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Connection", Modifier.weight(1f), style = MaterialTheme.typography.titleMedium)
                if (current != null) Chip("Connected", Tone.GOOD) else Chip("Not connected", Tone.NEUTRAL)
            }
            Row(verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Field("Host", host, Modifier.weight(3f), mono = true) { host = it }
                Field("Port", port, Modifier.weight(1f), mono = true) { port = it }
                val p = port.toIntOrNull()?.takeIf { it in 1..65535 }
                Primary(if (current == null) "Connect" else "Reconnect", enabled = host.isNotBlank() && p != null, busy = model.busy) {
                    p?.let { model.connect(host.trim(), it) }
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.weight(1f)) { Hint("The server's TLS certificate is pinned.") }
                Quiet("Disconnect", enabled = !model.busy && current != null) { model.disconnect() }
            }
        }
    }
}

/** The `.uaid` every user needs, and the fingerprint they check it by. */
@Composable
private fun UserServerFilePanel(model: CaModel, ca: CaService) {
    val connected = model.server != null
    Panel(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("User server file", style = MaterialTheme.typography.titleMedium)
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Label("CA fingerprint")
                CopyText(model.fingerprint, "Copy CA fingerprint")
            }
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Secondary("Export .uaid…", enabled = !model.busy && connected, icon = Glyph.SAVE) {
                    choose("Save the user server file", save = true, name = "${ca.state.serverName}.uaid")?.let {
                        model.exportUserServerFile(it)
                    }
                }
                Box(Modifier.weight(1f)) {
                    Hint(
                        if (!connected) "Connect first: the file carries the server's address."
                        else "Give this file to every user. It holds no secrets. Tell users the fingerprint so they can check it.",
                    )
                }
            }
        }
    }
}
