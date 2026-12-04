package ua.messenger.ca

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import ua.messenger.protocol.EnrolmentState

/** The checks of 5.3.5, in the order the review runs them. */
private val CHECKS = listOf(
    "Invitation signature", "Code matches", "Keys valid", "Request signatures", "Name matches the invitation", "Request format",
)

/** The check a refusal's text names; "request format" is read first, before the other checks. */
private fun failedCheck(text: String) = when {
    "code proof" in text -> 1
    "public key" in text || "SK_enc is SK_sig" in text -> 2
    "subject" in text -> 4
    "signature" in text -> 3
    else -> CHECKS.lastIndex
}

/** A code the operator has not asked to see. */
private fun masked(length: Int) = grouped("•".repeat(length))

/** An open invitation whose requests arrived and wait for Approve or Reject. */
fun waitsForReview(model: CaModel, inv: Invitation): Boolean {
    if (inv.outcome != null || inv.answer != null) return false
    val state = model.states[inv.enrolmentId]
    return state is EnrolmentState.Requested || (state == null && inv.used)
}

/** Where an invitation stands, as the list shows it. */
private fun status(model: CaModel, inv: Invitation): Pair<String, Tone> {
    val state = model.states[inv.enrolmentId]
    return when (inv.outcome) {
        Outcome.ISSUED -> "Issued" to Tone.GOOD
        Outcome.REJECTED -> "Rejected" to Tone.BAD
        Outcome.EXPIRED -> "Expired" to Tone.NEUTRAL
        null -> when {
            waitsForReview(model, inv) -> "Waiting for review" to Tone.ATTENTION
            state is EnrolmentState.PopSubmitted -> "Issuing" to Tone.NEUTRAL
            inv.answer != null && state is EnrolmentState.Requested -> "Sending answer" to Tone.NEUTRAL
            inv.answer != null -> "Waiting for the user" to Tone.NEUTRAL
            else -> "Invited" to Tone.NEUTRAL
        }
    }
}

/**
 * The chip of check `i` when `failed` is the check that failed, if any. The review stops at the
 * first failure, so the checks after it did not run; a malformed request stops it before all but
 * the invitation signature.
 */
private fun checkChip(i: Int, failed: Int?): Pair<String, Tone> = when {
    failed == null || i == 0 -> "Passed" to Tone.GOOD
    i == failed -> "Failed" to Tone.BAD
    failed == CHECKS.lastIndex || i > failed -> "Not checked" to Tone.NEUTRAL
    else -> "Passed" to Tone.GOOD
}

/** 5.3: the open invitations, then the ended ones. */
@Composable
fun ColumnScope.EnrolmentsSection(model: CaModel, invite: () -> Unit, review: (Invitation) -> Unit) {
    // the codes the operator asked to see, by enrolmentId
    val shown = remember { mutableStateMapOf<String, String>() }
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text("Enrolments", Modifier.weight(1f), style = MaterialTheme.typography.headlineSmall)
        Primary("Invite a user", enabled = !model.busy, icon = Glyph.PLUS, onClick = invite)
    }
    if (model.invitations.isEmpty()) {
        NoInvitations(model, invite)
        return
    }

    val open = model.invitations.filter { it.outcome == null }.sortedByDescending { it.createdAt }
    val ended = model.invitations.filter { it.outcome != null }.sortedByDescending { it.createdAt }
    Panel(Modifier.fillMaxWidth().weight(1f)) {
        TableRow(vertical = 10.dp) {
            Box(Modifier.weight(1f)) { SectionLabel("Name") }
            Box(Modifier.width(260.dp)) { SectionLabel("Code") }
            Box(Modifier.width(128.dp)) { SectionLabel("Deadline") }
            Box(Modifier.width(236.dp)) { SectionLabel("Status") }
        }
        Rule()
        LazyColumn(Modifier.fillMaxWidth().weight(1f)) {
            items(open, key = { it.enrolmentId }) { InvitationRow(model, it, shown, review) }
            if (ended.isNotEmpty()) {
                item { Box(Modifier.padding(start = 16.dp, top = 16.dp, bottom = 6.dp)) { SectionLabel("History") } }
                items(ended, key = { it.enrolmentId }) { InvitationRow(model, it, shown, review) }
            }
        }
    }
}

@Composable
private fun NoInvitations(model: CaModel, invite: () -> Unit) {
    Panel(Modifier.fillMaxWidth()) {
        Column(
            Modifier.fillMaxWidth().padding(32.dp), horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text("No invitations yet", style = MaterialTheme.typography.titleMedium)
            Hint("Invite a user to start an enrolment.")
            Primary("Invite a user", enabled = !model.busy, icon = Glyph.PLUS, onClick = invite)
        }
    }
}

/** One invitation: name, code, deadline and status; Review once the requests wait for it. */
@Composable
private fun InvitationRow(model: CaModel, inv: Invitation, shown: MutableMap<String, String>, review: (Invitation) -> Unit) {
    val (text, tone) = status(model, inv)
    TableRow {
        Text(inv.displayName, Modifier.weight(1f), style = MaterialTheme.typography.labelLarge)
        Row(Modifier.width(260.dp), verticalAlignment = Alignment.CenterVertically) {
            when {
                inv.used -> Hint("Used")
                inv.outcome != null -> Hint("Not used")
                else -> CodeCell(model, inv.enrolmentId, shown)
            }
        }
        Text(dateTime(inv.expiresAt), Modifier.width(128.dp), style = MaterialTheme.typography.bodySmall)
        Row(Modifier.width(236.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Box(Modifier.weight(1f)) { Chip(text, tone) }
            if (text == "Waiting for review") Primary("Review", enabled = !model.busy) { review(inv) }
        }
    }
    Rule(C.sidebar)
}

/** An unused code: masked until Show, which reads it from the key store; Copy without spaces. */
@Composable
private fun RowScope.CodeCell(model: CaModel, id: String, shown: MutableMap<String, String>) {
    val clipboard = LocalClipboardManager.current
    val code = shown[id]
    Text(code?.let(::grouped) ?: masked(16), Modifier.weight(1f), style = MONO)
    IconAction(if (code == null) Glyph.EYE else Glyph.EYE_OFF, if (code == null) "Show code" else "Hide code", !model.busy) {
        if (code != null) shown.remove(id) else model.code(id) { shown[id] = it }
    }
    IconAction(Glyph.COPY, "Copy code", !model.busy) { model.code(id) { clipboard.setText(AnnotatedString(it)) } }
}

/** 5.3.2: the invitation's name and its two validities. */
@Composable
fun InviteSheet(model: CaModel, close: () -> Unit, created: (NewInvitation) -> Unit) {
    var name by remember { mutableStateOf("") }
    var inviteDays by remember { mutableStateOf("7") }
    var certDays by remember { mutableStateOf("730") }
    val invite = inviteDays.toIntOrNull()?.takeIf { it in 1..7 }
    val cert = certDays.toIntOrNull()?.takeIf { it > 0 }
    Sheet("Invite a user", onClose = { if (!model.busy) close() }, width = 640.dp) {
        Field("Display name", name, Modifier.fillMaxWidth(), placeholder = "As on the person's ID") { name = it }
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.Top) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Field("Invitation valid for, days", inviteDays, error = "1 to 7".takeIf { invite == null }) { inviteDays = it }
                Hint("1 to 7 days")
            }
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Field("Certificates valid for, days", certDays, error = "a positive number".takeIf { cert == null }) { certDays = it }
            }
        }
        if (model.server == null) Hint("Connect to the server first")
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Primary("Create invite", enabled = name.isNotBlank() && invite != null && cert != null && model.server != null, busy = model.busy) {
                if (invite != null && cert != null) model.invite(name, invite, cert, created)
            }
            Quiet("Cancel", enabled = !model.busy, onClick = close)
        }
    }
}

/** The code, shown once after the invitation is registered. */
@Composable
fun InvitedSheet(invitation: NewInvitation, done: () -> Unit) {
    val clipboard = LocalClipboardManager.current
    var show by remember { mutableStateOf(false) }
    Sheet("Invitation for ${invitation.displayName}", onClose = done) {
        Column(
            Modifier.fillMaxWidth().background(C.sidebar, RoundedCornerShape(8.dp)).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            SectionLabel("Code")
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SelectionContainer(Modifier.weight(1f)) {
                    Text(if (show) grouped(invitation.code) else masked(invitation.code.length), style = MONO.copy(fontSize = 22.sp))
                }
                Secondary(if (show) "Hide" else "Show", icon = if (show) Glyph.EYE_OFF else Glyph.EYE) { show = !show }
                Secondary("Copy", icon = Glyph.COPY) { clipboard.setText(AnnotatedString(invitation.code)) }
            }
        }
        Text("Complete before ${dateTime(invitation.expiresAt)}")
        Hint("Give this code to the person only.")
        Primary("Done", onClick = done)
    }
}

/** 5.3.5: the six checks, then Approve or Reject. */
@Composable
fun ReviewSheet(model: CaModel, inv: Invitation, close: () -> Unit) {
    var review by remember { mutableStateOf<Review?>(null) }
    LaunchedEffect(inv.enrolmentId) { model.review(inv.enrolmentId) { review = it } }
    val r = review
    Sheet(r?.applicant?.displayName ?: inv.displayName, onClose = { if (!model.busy) close() }, width = 620.dp) {
        r?.applicant?.let { CopyText(it.userId.toHexString(), "Copy UserID", color = C.ink2) }
        inv.requestedAt?.let { Hint("Request received ${dateTime(it)}") }
        if (r == null) {
            Hint(if (model.busy) "Checking the request…" else "The request could not be checked.")
        } else {
            val failed = r.failure?.let(::failedCheck)
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                SectionLabel("Checks")
                CHECKS.forEachIndexed { i, check ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(check, Modifier.weight(1f))
                        val (text, tone) = checkChip(i, failed)
                        Chip(text, tone)
                    }
                }
            }
            if (failed != null) Banner("${CHECKS[failed]}: failed · ${r.failure}", Tone.BAD)
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Primary("Approve", enabled = r != null && r.failure == null, busy = model.busy) { model.approve(inv.enrolmentId, close) }
            Destructive("Reject", enabled = r != null && !model.busy) { model.reject(inv.enrolmentId, close) }
            Quiet("Cancel", enabled = !model.busy, onClick = close)
        }
    }
}
