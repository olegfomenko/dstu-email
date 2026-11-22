package ua.messenger.ca

import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/**
 * What the CA app keeps on disk. The CA folder holds the key store, `ca.json`, and the server files
 * the server takes as they are: `ca_root.der` and the TLS certificate and key. A user's identity
 * folder gets `profile.json`. Bytes in JSON (certificates, identifiers, serials) are hex.
 */
private val json = Json { prettyPrint = true }

/** Where the server is and the DER of its TLS certificate, pinned. */
@Serializable
data class Server(val host: String, val port: Int, val pinnedCert: String)

/** One pair the CA issued (5.3.2); `revoked` once either certificate went on a CRL. */
@Serializable
data class IssuedUser(
    val userId: String,
    val displayName: String,
    val serialSig: String,
    val serialEnc: String,
    val notAfter: Long,
    var revoked: Boolean = false,
)

@Serializable
data class RevokedSerial(val serial: String, val revokedAt: Long, val reason: String)

/**
 * The CA's state: its key, the server's DNS name and TLS certificate (DER, the pin), the register,
 * every revocation so far, the CRL counter, and the server once connected.
 */
@Serializable
data class CaState(
    val keyId: String,
    val serverName: String,
    val tlsCert: String,
    val issued: MutableList<IssuedUser> = mutableListOf(),
    val revoked: MutableList<RevokedSerial> = mutableListOf(),
    var crlNumber: Long = 0,
    var server: Server? = null,
)

/** A user's identity: the pair, the CA to pin, the server to talk to. */
@Serializable
data class Profile(val userId: String, val certSig: String, val certEnc: String, val caRoot: String, val server: Server)

const val KEYS_FILE = "keys.bin"
const val CA_FILE = "ca.json"
const val PROFILE_FILE = "profile.json"
const val CA_ROOT_FILE = "ca_root.der"
const val TLS_CERT_FILE = "tls-cert.pem"
const val TLS_KEY_FILE = "tls-key.pem"

/** What the server needs from the CA, in the names its configuration expects. */
val SERVER_FILES = listOf(CA_ROOT_FILE, TLS_CERT_FILE, TLS_KEY_FILE)

/** Everything a CA folder needs to be opened elsewhere, with its wrapping key. */
val BACKUP_FILES = listOf(KEYS_FILE, CA_FILE) + SERVER_FILES

/** Copies `names` from `from` to `to`, keeping secret files readable by the owner only. */
fun copyFiles(names: List<String>, from: File, to: File) {
    require(from.canonicalFile != to.canonicalFile) { "choose another folder" }
    to.mkdirs()
    for (name in names) {
        val copy = File(from, name).copyTo(File(to, name), overwrite = true)
        if (name == KEYS_FILE || name == TLS_KEY_FILE) ownerOnly(copy)
    }
}

/** `rw-------`. */
fun ownerOnly(file: File) {
    Files.setPosixFilePermissions(file.toPath(), PosixFilePermissions.fromString("rw-------"))
}

/** Writes the file whole, replacing it atomically. */
private fun writeAtomically(file: File, text: String) {
    file.parentFile?.mkdirs()
    val tmp = File(file.parentFile, file.name + ".tmp")
    tmp.writeText(text)
    if (!tmp.renameTo(file)) error("cannot replace ${file.absolutePath}")
}

fun CaState.save(dir: File) = writeAtomically(File(dir, CA_FILE), json.encodeToString(this))

fun loadCaState(dir: File): CaState = json.decodeFromString(File(dir, CA_FILE).readText())

fun Profile.save(dir: File) = writeAtomically(File(dir, PROFILE_FILE), json.encodeToString(this))

fun loadProfile(dir: File): Profile = json.decodeFromString(File(dir, PROFILE_FILE).readText())
