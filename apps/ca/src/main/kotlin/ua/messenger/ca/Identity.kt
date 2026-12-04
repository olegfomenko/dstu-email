package ua.messenger.ca

import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import ua.messenger.protocol.deriveWrappingKey
import ua.messenger.protocol.randomWrappingKey

/**
 * What the CA app keeps on disk. The CA folder holds the key store, `kdf.json` (how its key comes
 * from the passphrase), `ca.json`, and the server files the server takes as they are: `ca_root.der`
 * and the TLS certificate and key. Bytes in JSON are hex.
 */
private val json = Json { prettyPrint = true }

const val KEYS_FILE = "keys.bin"
const val KDF_FILE = "kdf.json"
const val CA_FILE = "ca.json"
const val CA_ROOT_FILE = "ca_root.der"
/** The last CRL the CA signed, kept until a later one replaces it. */
const val CRL_FILE = "crl.der"
const val TLS_CERT_FILE = "tls-cert.pem"
const val TLS_KEY_FILE = "tls-key.pem"
/** The one entry of the user server file. */
const val SERVER_PROFILE_FILE = "server.json"

/** What the server needs from the CA, in the names its configuration expects. */
val SERVER_FILES = listOf(CA_ROOT_FILE, TLS_CERT_FILE, TLS_KEY_FILE)

/** Everything a CA folder needs to be opened elsewhere with its passphrase. */
val BACKUP_FILES = listOf(KEYS_FILE, KDF_FILE, CA_FILE) + SERVER_FILES

/** Where the server is and the DER of its TLS certificate, pinned. */
@Serializable
data class Server(val host: String, val port: Int, val pinnedCert: String)

/**
 * One pair the CA issued (5.3.7), with both certificates (DER) for *CA upload certificates*;
 * `listed` once the server listed it, `revoked` once either certificate went on a CRL. `token` is
 * the serial number of the token of a pair from the earlier, CA-side enrolment, kept so that its
 * `ca.json` still reads; null for every pair since, as are the certificates of such a pair.
 */
@Serializable
data class IssuedUser(
    val userId: String,
    val displayName: String,
    val serialSig: String,
    val serialEnc: String,
    val notAfter: Long,
    var revoked: Boolean = false,
    val token: String? = null,
    val certSig: String? = null,
    val certEnc: String? = null,
    var listed: Boolean = true,
)

/** How an enrolment ended, once the CA no longer checks it. */
enum class Outcome { ISSUED, REJECTED, EXPIRED }

/**
 * One invitation of 5.3.2 and what the CA answered. The code and `y` sit in the key store under
 * [codeName] and [yName]; the answers are kept until the server holds them, so that a lost answer
 * is posted again with the same bytes: `answer` to the certification requests (the challenge or a
 * refusal), `result` to the decrypted challenge. `used` once the requests arrived; `outcome` once
 * the enrolment ended, when the secrets are gone.
 */
@Serializable
data class Invitation(
    val enrolmentId: String,
    val displayName: String,
    val validityDays: Int,
    val expiresAt: Long,
    val createdAt: Long,
    var used: Boolean = false,
    var requestedAt: Long? = null,
    /** The `UserID` of the requests, once the pair was issued. */
    var userId: String? = null,
    var answer: String? = null,
    var result: String? = null,
    var outcome: Outcome? = null,
) {
    val codeName get() = "code:$enrolmentId".toByteArray()
    val yName get() = "y:$enrolmentId".toByteArray()
}

@Serializable
data class RevokedSerial(val serial: String, val revokedAt: Long, val reason: String)

/**
 * The CA's state: its key, the server's DNS name and TLS certificate (DER, the pin), the register,
 * the invitations, every revocation so far, the CRL counter, and the server once connected.
 */
@Serializable
data class CaState(
    val keyId: String,
    val serverName: String,
    val tlsCert: String,
    val issued: MutableList<IssuedUser> = mutableListOf(),
    val invitations: MutableList<Invitation> = mutableListOf(),
    val revoked: MutableList<RevokedSerial> = mutableListOf(),
    var crlNumber: Long = 0,
    /** The number of the last CRL the server applied; below [crlNumber], one waits for upload. */
    var crlUploaded: Long = 0,
    /** When the server applied [crlUploaded]. */
    var crlUploadedAt: Long? = null,
    var server: Server? = null,
)

/**
 * How a key store's wrapping key comes from its passphrase: PBKDF2-HMAC-Kupyna-256 over a random
 * salt, in the CA folder.
 */
@Serializable
data class Kdf(val salt: String, val iterations: Int) {
    fun key(passphrase: String): ByteArray =
        deriveWrappingKey(passphrase, salt.hexToByteArray(), iterations.toUInt())

    companion object {
        /** A fresh salt; 600 000 iterations take about half a second on a current Mac. */
        fun new() = Kdf(randomWrappingKey().toHexString(), 600_000)
    }
}

/**
 * What every user's app needs to reach the server and trust this CA, in the user server file: where
 * the server is with its pinned TLS certificate, `serverId` (5.5) and `CA_root` (DER, hex). No
 * secrets: the CA gives the same file to everyone.
 */
@Serializable
data class ServerProfile(val server: Server, val serverId: String, val caRoot: String)

/** Copies `names` from `from` to `to`, keeping secret files readable by the owner only. */
fun copyFiles(names: List<String>, from: File, to: File) {
    require(from.canonicalFile != to.canonicalFile) { "choose another folder" }
    val taken = names.filter { File(to, it).exists() }
    require(taken.isEmpty()) { "${to.absolutePath} already holds ${taken.joinToString()}" }
    to.mkdirs()
    for (name in names) {
        val copy = File(to, name)
        // secret files are owner-only before anything is written into them
        copy.writeBytes(ByteArray(0))
        if (name == KEYS_FILE || name == TLS_KEY_FILE) ownerOnly(copy)
        File(from, name).inputStream().use { input -> copy.outputStream().use { input.copyTo(it) } }
    }
}

/** `rw-------`. */
fun ownerOnly(file: File) {
    Files.setPosixFilePermissions(file.toPath(), PosixFilePermissions.fromString("rw-------"))
}

/** Writes the file whole and synced to disk, replacing it atomically. */
fun writeAtomically(file: File, bytes: ByteArray) {
    file.parentFile?.mkdirs()
    val tmp = File(file.parentFile, file.name + ".tmp")
    FileOutputStream(tmp).use {
        it.write(bytes)
        it.fd.sync()
    }
    if (!tmp.renameTo(file)) error("cannot replace ${file.absolutePath}")
}

private fun writeAtomically(file: File, text: String) = writeAtomically(file, text.toByteArray())

fun CaState.save(dir: File) = writeAtomically(File(dir, CA_FILE), json.encodeToString(this))

fun loadCaState(dir: File): CaState = json.decodeFromString(File(dir, CA_FILE).readText())

fun Kdf.save(dir: File) = writeAtomically(File(dir, KDF_FILE), json.encodeToString(this))

fun loadKdf(dir: File): Kdf = json.decodeFromString(File(dir, KDF_FILE).readText())

/** The user server file: a zip holding [SERVER_PROFILE_FILE]. */
fun writeServerFile(file: File, profile: ServerProfile) {
    require(!file.exists()) { "${file.absolutePath} exists; choose another name" }
    ZipOutputStream(file.outputStream()).use { zip ->
        zip.putNextEntry(ZipEntry(SERVER_PROFILE_FILE))
        zip.write(json.encodeToString(profile).toByteArray())
        zip.closeEntry()
    }
}
