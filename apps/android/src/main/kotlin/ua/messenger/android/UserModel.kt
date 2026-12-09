package ua.messenger.android

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.io.File
import java.time.Instant
import kotlin.concurrent.thread
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import ua.messenger.protocol.EnrolmentState

/** Name of the threads that close identities and end sessions; the desktop app waits for them. */
const val CLOSING_THREAD = "closing"

/** Why an identity locked when the server ended its session (5.5.3). */
private const val ENDED = "The server ended the session."

/** What a failure says to the user. */
private val Throwable.text get() = message ?: toString()

private fun epochNow() = Instant.now().epochSecond

/** An enrolment that ended without certificates: the person's name, and the CA's reason, if any. */
class Ended(val displayName: String, val reason: String?)

/**
 * An identity locked until its passphrase or PIN is entered again (5.5.3): its folder and name,
 * and why.
 */
class Locked(val dir: File, val name: String, val why: String)

/** `T_idle` (5.12.1): the open identity locks after this long without user input. */
private const val IDLE_MS = 15 * 60 * 1000L

/** The message being written; kept while the user moves between tabs. */
class Draft {
    val to = mutableStateListOf<String>()
    val files = mutableStateListOf<File>()
    var subject by mutableStateOf("")
    var body by mutableStateOf("")

    /** Whether the user has begun writing; attachments alone do not count. */
    val started get() = to.isNotEmpty() || subject.isNotEmpty() || body.isNotEmpty()

    fun clear() {
        to.clear()
        files.clear()
        subject = ""
        body = ""
    }
}

/**
 * The state of the user app: the open identity with its messages and contacts, or its enrolment;
 * the draft, and the last message to the user. Service calls run off the UI thread, one at a time:
 * the user's actions under [busy], the background checks under [syncing] or alone, so a slow
 * server never disables the buttons.
 */
class UserModel(private val scope: CoroutineScope) {
    var service: UserService? by mutableStateOf(null)
        private set
    val messages = mutableStateListOf<StoredMessage>()
    val contacts = mutableStateListOf<Contact>()
    val draft = Draft()
    var message: String? by mutableStateOf(null)
    var busy: Boolean by mutableStateOf(false)
        private set
    var syncing: Boolean by mutableStateOf(false)
        private set
    /** The identity locked last, until it opens again or the user turns to another (5.5.3). */
    var locked: Locked? by mutableStateOf(null)
    /** The open identity whose enrolment runs, where it stood at the last check, and when. */
    var enrolment: Enrolment? by mutableStateOf(null)
        private set
    var enrolState: EnrolmentState? by mutableStateOf(null)
        private set
    var enrolCheckedAt: Long? by mutableStateOf(null)
        private set
    /**
     * A copy of what the enrolment saved, as of the last check: the times the waiting screen
     * shows. The enrolment changes its own in place, which Compose does not see.
     */
    var enrolSaved: Pending? by mutableStateOf(null)
        private set
    /** The step of a starting enrolment: 0 making keys, 1 sending the requests. */
    var enrolStep: Int by mutableStateOf(0)
        private set
    /** An enrolment that ended refused or expired, until the user starts again. */
    var ended: Ended? by mutableStateOf(null)
    /** When the last mail check succeeded, in epoch seconds. */
    var checkedAt: Long? by mutableStateOf(null)
        private set

    /** One call into a service at a time; the service is not thread-safe. */
    private val calls = Mutex()
    private var lastSyncError: String? = null
    /** When the user last gave input, in epoch milliseconds. */
    private var lastInput = System.currentTimeMillis()

    /** Runs `block` off the UI thread under [busy]; `onDone` runs on it when the block succeeds. */
    private fun work(what: String, onDone: () -> Unit = {}, block: suspend () -> String?) {
        if (busy) return
        busy = true
        scope.launch {
            try {
                message = calls.withLock { withContext(Dispatchers.IO) { block() } }
                onDone()
            } catch (e: SessionEnded) {
                lock(ENDED)
            } catch (e: Exception) {
                message = "$what failed: ${e.text}"
            } finally {
                busy = false
            }
        }
    }

    private fun current() = service ?: error("no identity open")

    /** Shows `s`'s messages and contacts if it is the open service, or `adopt`s it as that. */
    private suspend fun refresh(s: UserService, adopt: Boolean = false) {
        s.deleteExpired()
        val list = s.messages()
        withContext(Dispatchers.Main) {
            if (!adopt && service !== s) return@withContext
            service = s
            messages.clear()
            messages.addAll(list)
            contacts.clear()
            contacts.addAll(s.state.contacts)
        }
    }

    /**
     * The identity in `dir`, opened with its passphrase or token PIN; a pending one shows that. A
     * draft stays only for the identity it was written in.
     */
    fun open(dir: File, secret: String) = work("Open", onDone = {
        if (locked?.dir != dir) draft.clear()
        locked = null
        touched()
    }) {
        if (isPending(dir)) {
            val e = Enrolment.open(dir, secret)
            withContext(Dispatchers.Main) { enrolment = e }
            runCatching { checkLocked(e) }.exceptionOrNull()?.let { "Check failed: ${it.text}" }
        } else {
            adopt(UserService.open(dir, secret))
            null
        }
    }

    // ---- Enrolment (5.3) ----

    /** 5.3.2: the invitation of the code on the server of `server`. */
    fun find(server: ServerProfile, code: String, onFound: (Found) -> Unit) {
        var found: Found? = null
        work("Finding the invitation", onDone = { found?.let(onFound) }) {
            found = Enrolment.find(server, code)
            null
        }
    }

    /** 5.3.4 into the new folder `dir`: keys made, requests saved and sent; then the CA's turn. */
    fun enrol(dir: File, server: ServerProfile, found: Found, token: Boolean, secret: String) {
        enrolStep = 0
        work("Enrolment") {
            val e = Enrolment.start(dir, server, found, token, secret)
            withContext(Dispatchers.Main) { enrolStep = 1 }
            val sent = runCatching { e.submitRequests() }
            withContext(Dispatchers.Main) {
                enrolment = e
                enrolState = if (sent.isSuccess) EnrolmentState.Requested else EnrolmentState.Invited
                enrolCheckedAt = sent.getOrNull()?.let { epochNow() }
                enrolSaved = e.pending.copy()
            }
            sent.exceptionOrNull()?.let { "Sending the request failed: ${it.message}; it is sent again on the next check" }
        }
    }

    /** Where the enrolment stands, and what follows on its own: the answer, issue, or the end. */
    fun checkEnrolment(quiet: Boolean = false) {
        val e = enrolment ?: return
        if (busy) return
        if (!quiet) {
            work("Check") { checkLocked(e); null }
            return
        }
        scope.launch {
            if (!calls.tryLock()) return@launch
            try {
                checkLocked(e)
            } catch (x: Exception) {
                message = "Check failed: ${x.text}"
            } finally {
                calls.unlock()
            }
        }
    }

    /** One check of `e`, under [calls]: issued, it opens; refused or expired, the keys go. */
    private suspend fun checkLocked(e: Enrolment) {
        val state = withContext(Dispatchers.IO) { e.check() }
        when (state) {
            EnrolmentState.Issued -> {
                val s = withContext(Dispatchers.IO) { e.issue() }
                withContext(Dispatchers.Main) { enrolment = null }
                adopt(s)
            }
            is EnrolmentState.Rejected, EnrolmentState.Expired -> {
                withContext(Dispatchers.IO) { e.end() }
                withContext(Dispatchers.Main) {
                    enrolment = null
                    ended = Ended(e.pending.displayName, (state as? EnrolmentState.Rejected)?.let { refusal(it.info) })
                }
            }
            else -> withContext(Dispatchers.Main) {
                enrolState = state
                enrolCheckedAt = epochNow()
                enrolSaved = e.pending.copy()
            }
        }
    }

    /**
     * Locks a token identity whose token was pulled out: no slot holds a token, or the library says
     * it is gone. Any other failure of the check leaves the identity open.
     */
    fun checkToken() {
        val s = service
        val e = enrolment
        if ((s?.token ?: e?.token) == null || busy) return
        scope.launch {
            val check = runCatching {
                calls.withLock { withContext(Dispatchers.IO) { s?.tokenPresent() ?: e?.tokenPresent() ?: true } }
            }
            val text = check.exceptionOrNull()?.message ?: ""
            val gone = check.getOrNull() == false || "not present" in text || "was removed" in text
            if (gone && service === s && enrolment === e) lock("The token was removed.")
        }
    }

    /** Makes `s` the open identity; closed if that fails, as when the window went meanwhile. */
    private suspend fun adopt(s: UserService) {
        try {
            refresh(s, adopt = true)
        } catch (e: Throwable) {
            s.close()
            throw e
        }
    }

    /**
     * The window is gone, and with it [scope]: the identity closes, releasing its key store, once
     * the call in flight, if any, has finished; read after it, as it may have opened one.
     */
    fun dispose() {
        closing { service?.close() }
        closing { enrolment?.close() }
    }

    /**
     * Runs `close` after the call in flight, if any, on a thread of its own, which the window's
     * [scope] cannot cancel and the desktop app waits for. A failure to close is not the user's.
     */
    private fun closing(close: () -> Unit) {
        thread(name = CLOSING_THREAD) { runBlocking { calls.withLock { runCatching(close) } } }
    }

    /** Closes the identity once no action runs; a mail check in flight finishes first. */
    fun close() {
        if (busy) return
        draft.clear()
        release()
    }

    /**
     * Locks the open identity (5.5.3): its content goes from the screen at once, and it closes,
     * which ends its session; only its passphrase or PIN opens it again. The draft stays.
     */
    fun lock(why: String = "Locked.") {
        val dir = service?.dir ?: enrolment?.dir ?: return
        val name = service?.displayName ?: enrolment?.pending?.displayName ?: dir.name
        val secret = if ((service?.token ?: enrolment?.token) != null) "PIN" else "passphrase"
        release()
        locked = Locked(dir, name, "$why Enter the $secret to continue.")
    }

    /** User input: the lock after `T_idle` counts from now. */
    fun touched() {
        lastInput = System.currentTimeMillis()
    }

    /** Locks the open identity after `T_idle` without user input (5.5.3). */
    fun checkIdle() {
        if (service != null && System.currentTimeMillis() - lastInput > IDLE_MS) {
            lock("Locked after ${IDLE_MS / 60_000} minutes without use.")
        }
    }

    /** Hides the open identity or enrolment and closes it after the call in flight. */
    private fun release() {
        enrolment?.let { e ->
            enrolment = null
            enrolState = null
            enrolCheckedAt = null
            enrolSaved = null
            message = null
            closing { e.close() }
        }
        val s = service ?: return
        service = null
        messages.clear()
        contacts.clear()
        message = null
        lastSyncError = null
        checkedAt = null
        closing { s.close() }
    }

    /** Lists and opens new messages in the background; quiet unless something changed. */
    fun sync() {
        val s = service ?: return
        if (syncing) return
        syncing = true
        scope.launch {
            try {
                val r = calls.withLock {
                    if (service !== s) return@withLock null
                    withContext(Dispatchers.IO) {
                        // expired messages go even while the server is unreachable
                        val expired = s.deleteExpired()
                        val r = runCatching { s.sync() }
                        if (expired > 0 || (r.getOrNull()?.received ?: 0) > 0) refresh(s)
                        r.getOrThrow()
                    }
                } ?: return@launch
                lastSyncError = null
                checkedAt = epochNow()
                val text = listOfNotNull(
                    "${r.received} new message(s)".takeIf { r.received > 0 },
                    "${r.failed.size} rejected: ${r.failed.joinToString("; ")}".takeIf { r.failed.isNotEmpty() },
                    "more mail is waiting".takeIf { r.more },
                ).joinToString("; ")
                if (text.isNotEmpty() && service === s) message = text
            } catch (e: SessionEnded) {
                if (service === s) lock(ENDED)
            } catch (e: Exception) {
                // a server that stays down is reported once, not every 30 seconds
                val text = "Checking mail failed: ${e.text}"
                if (text != lastSyncError && service === s) message = text
                lastSyncError = text
            } finally {
                syncing = false
            }
        }
    }

    /** 5.7 of the draft; it is cleared once the server took the message. */
    fun send(onSent: () -> Unit) {
        val to = draft.to.toList()
        val files = draft.files.toList()
        val subject = draft.subject
        val body = draft.body
        work("Send", onSent) {
            val s = current()
            s.send(to, subject, body, files)
            withContext(Dispatchers.Main) { draft.clear() }
            // the message is sent whatever the mail check that shows it in Sent does
            val check = runCatching { s.sync() }
            refresh(s)
            check.fold({ "Sent" }, { "Sent; checking mail failed: ${it.message}" })
        }
    }

    /** Marks `m` read on screen at once and on disk off the UI thread. */
    fun markRead(m: StoredMessage) {
        val s = service ?: return
        if (m.read) return
        val i = messages.indexOfFirst { it.id == m.id }
        if (i >= 0) messages[i] = m.copy(read = true)
        scope.launch {
            try {
                calls.withLock { withContext(Dispatchers.IO) { if (service === s) s.markRead(m) } }
            } catch (e: Exception) {
                message = "Marking as read failed: ${e.text}"
            }
        }
    }

    fun addContact(userId: String, onDone: () -> Unit) = work("Contact", onDone) {
        val s = current()
        val c = s.addContact(userId)
        refresh(s)
        "Added ${c.displayName}"
    }

    fun removeContact(userId: String) = work("Contact") {
        val s = current()
        s.removeContact(userId)
        refresh(s)
        null
    }

    fun saveAttachment(m: StoredMessage, a: StoredAttachment, to: File) = work("Save") {
        val s = current()
        require(!to.exists()) { "${to.absolutePath} exists; choose another name" }
        s.attachmentFile(m, a).copyTo(to)
        "Saved ${to.absolutePath}"
    }
}
