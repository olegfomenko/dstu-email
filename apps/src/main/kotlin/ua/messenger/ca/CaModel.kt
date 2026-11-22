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
import ua.messenger.protocol.randomWrappingKey

/** What an enrolment leaves the operator with: the identity folder and the key the user needs. */
data class Enrolment(val userId: String, val displayName: String, val dir: File, val wrappingKeyHex: String)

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
    /** The wrapping key of the last backup, shown once. */
    var backupKey: String? by mutableStateOf(null)

    private fun work(what: String, block: suspend () -> String?) {
        if (busy) return
        busy = true
        scope.launch {
            try {
                message = withContext(Dispatchers.IO) { block() }
            } catch (e: Exception) {
                message = "$what failed: ${e.message ?: e.toString()}"
            } finally {
                busy = false
            }
        }
    }

    private suspend fun refresh(service: CaService) {
        val i = service.info()
        withContext(Dispatchers.Main) {
            ca = service
            info = i
            server = service.state.server
            issued.clear()
            issued.addAll(service.state.issued.map { it.copy() })
        }
    }

    /**
     * Opens the CA in `dir` with the key from the keychain, or with `restoreKeyHex` (a backup), which
     * is then kept in the keychain; or creates the CA when the folder is new.
     */
    fun openOrCreate(dir: File, name: String, serverName: String, days: Int, restoreKeyHex: String) = work("Open") {
        val service = if (CaService.exists(dir)) {
            val restore = restoreKeyHex.trim()
            if (restore.isEmpty()) {
                CaService.open(dir, Keychain.load(dir) ?: error("no wrapping key for ${dir.absolutePath} in the keychain"))
            } else {
                val key = restore.hexToByteArray()
                CaService.open(dir, key).also { Keychain.store(dir, key) }
            }
        } else {
            require(name.isNotBlank()) { "the CA needs a name" }
            val key = randomWrappingKey()
            // the key first: a CA on disk whose key was never kept could not be opened again
            Keychain.store(dir, key)
            CaService.create(dir, key, name, serverName.trim(), days)
        }
        refresh(service)
        null
    }

    fun close() {
        ca?.close()
        ca = null
        info = null
        issued.clear()
        lastEnrolment = null
        lastCrl = null
        backupKey = null
    }

    /** 5.3.2: a new identity folder with a fresh wrapping key, shown once to the operator. */
    fun enroll(dir: File, displayName: String, days: Int) = work("Enrolment") {
        val service = ca ?: error("no CA open")
        val key = randomWrappingKey()
        val user = service.enroll(dir, key, displayName, days)
        refresh(service)
        withContext(Dispatchers.Main) {
            lastEnrolment = Enrolment(user.userId, user.displayName, dir, key.toHexString())
        }
        "Enrolled ${user.displayName}"
    }

    fun uploadPair(dir: File) = work("Upload") {
        (ca ?: error("no CA open")).uploadPair(dir)
        "Pair listed on the server"
    }

    /** 5.4: the next CRL, complete; kept for the upload. */
    fun revoke(userIds: List<String>, reason: RevocationReason) = work("Revocation") {
        val service = ca ?: error("no CA open")
        val crl = service.revokeUsers(userIds, reason)
        refresh(service)
        withContext(Dispatchers.Main) { lastCrl = crl }
        "CRL issued, ${crl.size} bytes; upload it or save it"
    }

    fun uploadCrl() = work("CRL upload") {
        val removed = (ca ?: error("no CA open")).uploadCrl(lastCrl ?: error("no CRL to upload"))
        "CRL applied; ${removed.size} user(s) removed from the directory"
    }

    fun saveCrl(file: File) = work("CRL save") {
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

    /** A copy of the CA folder; its wrapping key is shown once. */
    fun backup(to: File) = work("Backup") {
        val service = ca ?: error("no CA open")
        val key = Keychain.load(service.dir) ?: error("no wrapping key in the keychain")
        service.backup(to)
        withContext(Dispatchers.Main) { backupKey = key.toHexString() }
        "CA backed up to ${to.absolutePath}"
    }
}
