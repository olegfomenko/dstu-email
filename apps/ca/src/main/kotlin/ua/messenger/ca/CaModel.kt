package ua.messenger.ca

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import ua.messenger.protocol.CertInfo
import ua.messenger.protocol.RevocationReason

/**
 * What an enrolment leaves the operator with: the identity file, the upload's outcome, and the
 * token's serial number when the keys went onto one.
 */
data class Enrolment(
    val userId: String,
    val displayName: String,
    val file: File,
    val uploadError: String?,
    val token: String? = null,
)

/** The steps of an enrolment onto a token, in order; the last is the upload. */
val TOKEN_STEPS = listOf(
    "Set PINs and wipe the token",
    "Generate key pairs on the token",
    "Sign the request on the token",
    "Issue certificates",
    "Proof of possession",
    "Store certificates on the token",
    "Upload to the server",
)

/** An enrolment onto a token: the step running, or the one that stopped it and why; then done. */
data class TokenRun(val displayName: String, val step: Int = 0, val error: String? = null, val done: Boolean = false)

/**
 * The state of the CA app: one open CA, its register, its server, and the last message to the
 * operator. Every call into the service runs off the UI thread; the state is Compose state.
 */
class CaModel(private val scope: CoroutineScope) {
    var ca: CaService? by mutableStateOf(null)
        private set
    var info: CertInfo? by mutableStateOf(null)
        private set
    var server: Server? by mutableStateOf(null)
        private set
    val issued = mutableStateListOf<IssuedUser>()
    var message: String? by mutableStateOf(null)
    var busy: Boolean by mutableStateOf(false)
        private set
    var lastEnrolment: Enrolment? by mutableStateOf(null)
    var lastCrl: ByteArray? by mutableStateOf(null)
        private set
    /** The enrolment onto a token being shown, if any. */
    var tokenRun: TokenRun? by mutableStateOf(null)
    /** The number of a signed CRL the server has not applied yet, if any. */
    var pendingCrl: Long? by mutableStateOf(null)
        private set

    /** Runs `block` off the UI thread; `onDone` runs on it when the block succeeded. */
    private fun work(what: String, onDone: () -> Unit = {}, block: suspend () -> String?) {
        if (busy) return
        busy = true
        scope.launch {
            try {
                message = withContext(Dispatchers.IO) { block() }
                onDone()
            } catch (e: Exception) {
                message = "$what failed: ${e.message ?: e.toString()}"
            } finally {
                busy = false
            }
        }
    }

    private suspend fun refresh(service: CaService) {
        val i = service.info()
        val crl = service.storedCrl()
        withContext(Dispatchers.Main) {
            ca = service
            info = i
            server = service.state.server
            issued.clear()
            issued.addAll(service.state.issued.map { it.copy() })
            lastCrl = crl
            pendingCrl = service.state.crlNumber.takeIf { it > service.state.crlUploaded }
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
        server = null
        issued.clear()
        lastEnrolment = null
        tokenRun = null
        lastCrl = null
        pendingCrl = null
        message = null
    }

    /**
     * 5.3.2: a new identity file whose keys open with `passphrase`, then its pair uploaded to the
     * server; a failed upload leaves the file, which can be uploaded again later.
     */
    fun enroll(file: File, passphrase: String, displayName: String, days: Int, onDone: () -> Unit) =
        work("Enrolment", onDone) {
            val service = ca ?: error("no CA open")
            val user = service.enroll(file, passphrase, displayName, days)
            val uploadError = runCatching { service.uploadPair(file) }.exceptionOrNull()?.let { it.message ?: it.toString() }
            refresh(service)
            withContext(Dispatchers.Main) {
                lastEnrolment = Enrolment(user.userId, user.displayName, file, uploadError)
            }
            if (uploadError == null) "Enrolled ${user.displayName}; the pair is listed on the server"
            else "Enrolled ${user.displayName}, but the upload failed: $uploadError"
        }

    /**
     * 5.3.2 onto the token plugged in, then the pair uploaded; [tokenRun] follows the steps, and a
     * failure stops it at its step instead of becoming a message.
     */
    fun enrollToken(file: File, soPin: String, newSoPin: String, pin: String, displayName: String, days: Int) {
        val service = ca ?: return
        if (busy) return
        busy = true
        tokenRun = TokenRun(displayName)
        scope.launch {
            try {
                val user = withContext(Dispatchers.IO) {
                    service.enrollToken(file, soPin, newSoPin, pin, displayName, days) { step ->
                        scope.launch { tokenRun = tokenRun?.copy(step = step) }
                    }
                }
                tokenRun = tokenRun?.copy(step = TOKEN_STEPS.lastIndex)
                val uploadError = withContext(Dispatchers.IO) {
                    runCatching { service.uploadPair(file) }.exceptionOrNull()?.let { it.message ?: it.toString() }
                }
                withContext(Dispatchers.IO) { refresh(service) }
                lastEnrolment = Enrolment(user.userId, user.displayName, file, uploadError, user.token)
                tokenRun = tokenRun?.copy(done = true)
            } catch (e: Exception) {
                val text = e.message ?: e.toString()
                // the only PIN a run types in is the current SO PIN, at its first step
                tokenRun = tokenRun?.copy(error = if ("PIN is incorrect" in text) "wrong SO PIN" else text)
            } finally {
                busy = false
            }
        }
    }

    /** *CA upload certificates* for an identity file this CA issued earlier. */
    fun uploadPair(file: File) = work("Upload", onDone = {
        lastEnrolment = lastEnrolment?.let { if (it.file == file) it.copy(uploadError = null) else it }
    }) {
        (ca ?: error("no CA open")).uploadPair(file)
        "Pair listed on the server"
    }

    /** 5.4: the next CRL, complete, uploaded at once when a server is set; else it waits on disk. */
    fun revoke(userId: String, reason: RevocationReason, onDone: () -> Unit) = work("Revocation", onDone) {
        val service = ca ?: error("no CA open")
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
        val service = ca ?: error("no CA open")
        val removed = service.uploadCrl(lastCrl ?: error("no CRL to upload"))
        refresh(service)
        "CRL applied; ${removed.size} user(s) removed from the directory"
    }

    fun saveCrl(file: File) = work("CRL save") {
        require(!file.exists()) { "${file.absolutePath} exists; choose another name" }
        file.writeBytes(lastCrl ?: error("no CRL to save"))
        "CRL written to ${file.absolutePath}"
    }

    fun connect(host: String, port: Int) = work("Connect") {
        val service = ca ?: error("no CA open")
        service.connect(host, port)
        refresh(service)
        "Connected to $host:$port"
    }

    fun disconnect() = work("Settings") {
        val service = ca ?: error("no CA open")
        service.setServer(null)
        refresh(service)
        "Server unset"
    }

    fun exportServerFiles(to: File) = work("Export") {
        (ca ?: error("no CA open")).exportServerFiles(to)
        "Server files written to ${to.absolutePath}"
    }

    /** A copy of the CA folder; it opens with the same passphrase. */
    fun backup(to: File) = work("Backup") {
        (ca ?: error("no CA open")).backup(to)
        "CA backed up to ${to.absolutePath}; it opens with the CA's passphrase"
    }
}
