package ua.messenger.ca

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import ua.messenger.protocol.ApplicantInfo
import ua.messenger.protocol.CertInfo
import ua.messenger.protocol.EnrolmentState
import ua.messenger.protocol.FfiException
import ua.messenger.protocol.RevocationReason
import ua.messenger.protocol.TokenInfo
import ua.messenger.protocol.nowSeconds
import ua.messenger.protocol.tokenInit
import ua.messenger.protocol.tokens

/** The only token model enrolment takes (5.2). */
const val DIAMOND = "DIAMOND 2000"

/** The steps of *Initialize a token*, as the operator sees them. */
val TOKEN_STEPS = listOf("Find token", "Set SO PIN", "Set user PIN")

/** An initialization of a token: the step running, or the one that stopped it and why; or done. */
data class TokenRun(val step: Int = 0, val token: TokenInfo? = null, val error: String? = null, val done: Boolean = false)

/** A new invitation, to show once: the code as the person types it and the deadline. */
class NewInvitation(val displayName: String, val code: String, val expiresAt: Long)

/** The outcome of the six checks of 5.3.5: the user when all passed, else the failure's text. */
class Review(val applicant: ApplicantInfo?, val failure: String?)

/**
 * The state of the CA app: one open CA, its register, its invitations and where each stands, its
 * server, and the last message to the operator. Every call into the service runs off the UI thread,
 * one at a time; the state is Compose state.
 */
class CaModel(private val scope: CoroutineScope) {
    var ca: CaService? by mutableStateOf(null)
        private set
    var info: CertInfo? by mutableStateOf(null)
        private set
    var fingerprint: String by mutableStateOf("")
        private set
    var server: Server? by mutableStateOf(null)
        private set
    val issued = mutableStateListOf<IssuedUser>()
    val invitations = mutableStateListOf<Invitation>()
    /** Where each open invitation stood at the last check, by `enrolmentId`. */
    val states = mutableStateMapOf<String, EnrolmentState>()
    /** When the last check of the invitations ran, if any did. */
    var checkedAt: Long? by mutableStateOf(null)
        private set
    var message: String? by mutableStateOf(null)
    var busy: Boolean by mutableStateOf(false)
        private set
    var lastCrl: ByteArray? by mutableStateOf(null)
        private set
    /** The number of a signed CRL the server has not applied yet, if any. */
    var pendingCrl: Long? by mutableStateOf(null)
        private set
    /** The initialization of a token being shown, if any. */
    var tokenRun: TokenRun? by mutableStateOf(null)

    /** The service is not thread-safe: one call at a time, the automatic check included. */
    private val lock = Mutex()

    /** Runs `block` off the UI thread; `onDone` runs on it when the block succeeded. */
    private fun work(what: String, onDone: () -> Unit = {}, block: suspend () -> String?) {
        if (busy) return
        busy = true
        scope.launch {
            try {
                message = lock.withLock { withContext(Dispatchers.IO) { block() } }
                onDone()
            } catch (e: Exception) {
                message = "$what failed: ${e.message ?: e.toString()}"
            } finally {
                busy = false
            }
        }
    }

    /**
     * Runs `block` as [work] does, then hands its value to `onDone` on the UI thread; nothing is
     * shown to the operator unless it fails.
     */
    private fun <T : Any> fetch(what: String, onDone: (T) -> Unit, block: suspend () -> T) {
        var value: T? = null
        work(what, onDone = { value?.let(onDone) }) {
            value = block()
            null
        }
    }

    /** The open CA; actions run only while one is open. */
    private fun current() = ca ?: error("no CA open")

    private suspend fun refresh(service: CaService) {
        val i = service.info()
        val f = service.fingerprint()
        val crl = service.storedCrl()
        withContext(Dispatchers.Main) {
            ca = service
            info = i
            fingerprint = f
            server = service.state.server
            issued.clear()
            issued.addAll(service.state.issued.map { it.copy() })
            invitations.clear()
            invitations.addAll(service.state.invitations.map { it.copy() })
            lastCrl = crl
            pendingCrl = service.state.crlNumber.takeIf { it > service.state.crlUploaded }
        }
    }

    /** The check of 5.3 and what the CA does on its own; called with [lock] held. */
    private suspend fun checkLocked(service: CaService): List<String> {
        val result = withContext(Dispatchers.IO) { service.check() }
        refresh(service)
        withContext(Dispatchers.Main) {
            states.clear()
            states.putAll(result.states)
            checkedAt = nowSeconds().toLong()
        }
        return result.errors
    }

    /**
     * Checks every open invitation; `quiet` for the automatic check, which skips a turn while the
     * operator's own call runs and reports only failures.
     */
    fun check(quiet: Boolean = false) {
        val service = ca ?: return
        if (service.state.server == null) return
        if (quiet) {
            checkQuietly(service)
            return
        }
        work("Check") {
            val errors = checkLocked(service)
            if (errors.isEmpty()) null else throw IllegalStateException(errors.joinToString("; "))
        }
    }

    private fun checkQuietly(service: CaService) {
        if (busy) return
        scope.launch {
            if (!lock.tryLock()) return@launch
            try {
                val errors = checkLocked(service)
                if (errors.isNotEmpty()) message = "Check failed: ${errors.joinToString("; ")}"
            } catch (e: Exception) {
                message = "Check failed: ${e.message ?: e.toString()}"
            } finally {
                lock.unlock()
            }
        }
    }

    /** A new CA in `dir`, which must hold no CA files; its key store opens with `passphrase`. */
    fun create(dir: File, passphrase: String, name: String, serverName: String, days: Int) = work("Create") {
        require(dir.isAbsolute) { "choose the folder with Choose…" }
        refresh(CaService.create(dir, passphrase, name.trim(), serverName.trim(), days))
        "CA created; export the server files, start the server, then connect"
    }

    /** The CA in `dir`, opened with its passphrase. */
    fun open(dir: File, passphrase: String) = work("Open") {
        require(dir.isAbsolute) { "choose the folder with Choose…" }
        refresh(CaService.open(dir, passphrase))
        null
    }

    fun close() {
        if (busy) return
        ca?.close()
        ca = null
        info = null
        fingerprint = ""
        server = null
        issued.clear()
        invitations.clear()
        states.clear()
        checkedAt = null
        lastCrl = null
        pendingCrl = null
        tokenRun = null
        message = null
    }

    // ---- Enrolment ----

    /** 5.3.2: the invitation registered on the server; `onDone` gets the code to show once. */
    fun invite(displayName: String, inviteDays: Int, certDays: Int, onDone: (NewInvitation) -> Unit) =
        fetch("Invitation", onDone) {
            val service = current()
            val (invitation, code) = service.invite(displayName.trim(), inviteDays, certDays)
            refresh(service)
            NewInvitation(invitation.displayName, code, invitation.expiresAt)
        }

    /** The code of an open invitation, for Show or Copy. */
    fun code(enrolmentId: String, onCode: (String) -> Unit) = fetch("Code", onCode) {
        current().codeText(enrolmentId) ?: error("the invitation has ended")
    }

    /** 5.3.5: the six checks; `onDone` gets the user, or the check that failed. */
    fun review(enrolmentId: String, onDone: (Review) -> Unit) = fetch("Review", onDone) {
        try {
            Review(current().review(enrolmentId), null)
        } catch (e: FfiException.Rejected) {
            Review(null, e.message)
        }
    }

    /** 5.3.5: the challenge posted; issuance follows on its own once the user answers. */
    fun approve(enrolmentId: String, onDone: () -> Unit) = work("Approval", onDone) {
        val service = current()
        service.approve(enrolmentId)
        checkLocked(service)
        "Approved; the certificates are issued once the user's app answers the challenge"
    }

    /** 5.3.5: the refusal posted. */
    fun reject(enrolmentId: String, onDone: () -> Unit) = work("Rejection", onDone) {
        val service = current()
        service.reject(enrolmentId)
        checkLocked(service)
        "Rejected; the user's app shows the refusal"
    }

    /** *CA upload certificates* again for a pair the server did not list; the enrolment goes on. */
    fun list(userId: String) = work("Upload") {
        val service = current()
        service.list(service.state.issued.find { it.userId == userId } ?: error("no such user"))
        checkLocked(service)
        "Listed on the server"
    }

    // ---- Token ----

    /**
     * 5.2.2 on the one DIAMOND 2000 plugged in: the SO PIN replaced and the user PIN set, which
     * wipes the token. The run shows each step and where it stopped.
     */
    fun initToken(soPin: String, newSoPin: String, pin: String) {
        if (busy) return
        busy = true
        tokenRun = TokenRun()
        scope.launch {
            try {
                val token = onToken {
                    tokens(SISP11).singleOrNull()?.takeIf { it.model == DIAMOND } ?: error("plug in exactly one $DIAMOND")
                }
                tokenRun = TokenRun(1, token)
                onToken { tokenInit(SISP11, soPin, newSoPin, pin) }
                tokenRun = TokenRun(TOKEN_STEPS.size, token, done = true)
            } catch (e: Exception) {
                tokenRun = stopped(tokenRun ?: TokenRun(), e.message ?: e.toString())
            } finally {
                busy = false
            }
        }
    }

    /** A call into the token's library, off the UI thread and under [TOKEN_LOCK]. */
    private suspend fun <T> onToken(call: () -> T): T = withContext(Dispatchers.IO) { synchronized(TOKEN_LOCK) { call() } }

    /** `run` stopped by `error`, at the step the error names. */
    private fun stopped(run: TokenRun, error: String) = when {
        // the SO PIN was replaced before the user PIN failed
        "InitPIN" in error -> run.copy(step = 2, error = error)
        "PIN is incorrect" in error -> run.copy(error = "wrong SO PIN")
        else -> run.copy(error = error)
    }

    // ---- Revocation and the server ----

    /** 5.4: the next CRL, complete, uploaded at once when connected; else it waits on disk. */
    fun revoke(userId: String, reason: RevocationReason, onDone: () -> Unit) = work("Revocation", onDone) {
        val service = current()
        val crl = service.revokeUsers(listOf(userId), reason)
        val upload = service.state.server?.let { runCatching { service.uploadCrl(crl) } }
        refresh(service)
        when {
            upload == null -> "CRL signed; connect to the server and upload it"
            upload.isFailure -> "Revoked, but the CRL upload failed: ${upload.exceptionOrNull()?.message}"
            else -> "Revoked; the server applied the CRL"
        }
    }

    fun uploadCrl() = work("CRL upload") {
        val service = current()
        val removed = service.uploadCrl(lastCrl ?: error("no CRL to upload"))
        refresh(service)
        "CRL applied; ${removed.size} user(s) removed from the directory"
    }

    /**
     * `text` into `file`, replacing it if the user chose so in the save dialog: the users' CSV for
     * the quarterly review (4.6).
     */
    fun saveCsv(file: File, text: String) = work("Export") {
        file.writeText(text)
        "Users written to ${file.absolutePath}"
    }

    fun saveCrl(file: File) = work("CRL save") {
        require(!file.exists()) { "${file.absolutePath} exists; choose another name" }
        file.writeBytes(lastCrl ?: error("no CRL to save"))
        "CRL written to ${file.absolutePath}"
    }

    fun connect(host: String, port: Int) = work("Connect") {
        val service = current()
        service.connect(host, port)
        refresh(service)
        "Connected to $host:$port"
    }

    fun disconnect() = work("Settings") {
        val service = current()
        service.setServer(null)
        refresh(service)
        "Server unset"
    }

    fun exportServerFiles(to: File) = work("Export") {
        current().exportServerFiles(to)
        "Server files written to ${to.absolutePath}"
    }

    fun exportUserServerFile(to: File) = work("Export") {
        current().exportUserServerFile(to)
        "User server file written to ${to.absolutePath}"
    }

    /** A copy of the CA folder; it opens with the same passphrase. */
    fun backup(to: File) = work("Backup") {
        current().backup(to)
        "CA backed up to ${to.absolutePath}; it opens with the CA's passphrase"
    }
}
