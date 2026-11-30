package ua.messenger.user

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** Outlives the windows, for closing an identity after its window. */
private val CLOSING = CoroutineScope(Dispatchers.IO)

/** The message being written; kept while the user moves between tabs. */
class Draft {
    val to = mutableStateListOf<String>()
    val files = mutableStateListOf<File>()
    var subject by mutableStateOf("")
    var body by mutableStateOf("")

    fun clear() {
        to.clear()
        files.clear()
        subject = ""
        body = ""
    }
}

/**
 * The state of the user app: the open identity with its messages and contacts, the draft, and the
 * last message to the user. Service calls run off the UI thread, one
 * at a time: the user's actions under [busy], the background mail check under [syncing] alone, so
 * a slow server never disables the buttons.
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
    /** A token identity closed because its token was pulled out, until the user dismisses it. */
    var tokenRemoved: Boolean by mutableStateOf(false)
    /** When the last mail check succeeded, in epoch seconds. */
    var checkedAt: Long? by mutableStateOf(null)
        private set

    /** One call into a service at a time; the service is not thread-safe. */
    private val calls = Mutex()
    private var lastSyncError: String? = null

    /** Runs `block` off the UI thread under [busy]; `onDone` runs on it when the block succeeded. */
    private fun work(what: String, onDone: () -> Unit = {}, block: suspend () -> String?) {
        if (busy) return
        busy = true
        scope.launch {
            try {
                message = calls.withLock { withContext(Dispatchers.IO) { block() } }
                onDone()
            } catch (e: Exception) {
                message = "$what failed: ${e.message ?: e.toString()}"
            } finally {
                busy = false
            }
        }
    }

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

    /** A new identity from the CA's identity file and its passphrase, kept in `dir`; it opens at once. */
    fun importIdentity(file: File, dir: File, passphrase: String) = work("Import") {
        val s = UserService.importIdentity(dir, file, passphrase)
        adopt(s)
        "Imported ${s.displayName} into ${dir.absolutePath}"
    }

    /** The identity in `dir`, opened with its passphrase. */
    fun open(dir: File, passphrase: String) = work("Open") {
        adopt(UserService.open(dir, passphrase))
        null
    }

    /** The identity on the token plugged in, set up from its handover `file` in the new `dir`. */
    fun setUpToken(file: File, dir: File, pin: String) = work("Set up") {
        adopt(UserService.setUpToken(dir, file, pin))
        null
    }

    /** The token identity in `dir`, opened with the token's PIN. */
    fun openToken(dir: File, pin: String) = work("Open") {
        adopt(UserService.openToken(dir, pin))
        null
    }

    /**
     * Closes a token identity whose token was pulled out: no slot holds a token, or the library
     * says it is gone. Any other failure of the check leaves the identity open.
     */
    fun checkToken() {
        val s = service ?: return
        if (s.token == null || busy) return
        scope.launch {
            val check = runCatching { calls.withLock { withContext(Dispatchers.IO) { s.tokenPresent() } } }
            val text = check.exceptionOrNull()?.message ?: ""
            val gone = check.getOrNull() == false || "not present" in text || "was removed" in text
            if (gone && service === s && !busy) {
                close()
                tokenRemoved = true
            }
        }
    }

    /** Makes `s` the open identity; it is closed if that fails, as when the window went meanwhile. */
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
     * the call in flight, if any, has finished.
     */
    fun dispose() {
        CLOSING.launch {
            calls.withLock {
                service?.close()
                service = null
            }
        }
    }

    /** Closes the identity once no action runs; a mail check in flight finishes first. */
    fun close() {
        val s = service ?: return
        if (busy) return
        service = null
        messages.clear()
        contacts.clear()
        draft.clear()
        message = null
        lastSyncError = null
        checkedAt = null
        scope.launch { calls.withLock { withContext(Dispatchers.IO) { s.close() } } }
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
                checkedAt = java.time.Instant.now().epochSecond
                val text = listOfNotNull(
                    "${r.received} new message(s)".takeIf { r.received > 0 },
                    "${r.failed.size} rejected: ${r.failed.joinToString("; ")}".takeIf { r.failed.isNotEmpty() },
                    "more mail is waiting".takeIf { r.more },
                ).joinToString("; ")
                if (text.isNotEmpty() && service === s) message = text
            } catch (e: Exception) {
                // a server that stays down is reported once, not every 30 seconds
                val text = "Checking mail failed: ${e.message ?: e.toString()}"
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
            val s = service ?: error("no identity open")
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
                message = "Marking as read failed: ${e.message ?: e.toString()}"
            }
        }
    }

    fun addContact(userId: String, onDone: () -> Unit) = work("Contact", onDone) {
        val s = service ?: error("no identity open")
        val c = s.addContact(userId)
        refresh(s)
        "Added ${c.displayName}"
    }

    fun removeContact(userId: String) = work("Contact") {
        val s = service ?: error("no identity open")
        s.removeContact(userId)
        refresh(s)
        null
    }

    fun saveAttachment(m: StoredMessage, a: StoredAttachment, to: File) = work("Save") {
        val s = service ?: error("no identity open")
        require(!to.exists()) { "${to.absolutePath} exists; choose another name" }
        s.attachmentFile(m, a).copyTo(to)
        "Saved ${to.absolutePath}"
    }
}
