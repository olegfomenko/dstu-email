package ua.messenger.ca

import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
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

/** Where the server is and the DER of its TLS certificate, pinned. */
@Serializable
data class Server(val host: String, val port: Int, val pinnedCert: String)

/**
 * One pair the CA issued (5.3.7); `revoked` once either certificate went on a CRL. `token` is the
 * serial number of the token of a pair from the earlier, CA-side enrolment, kept so that its
 * `ca.json` still reads; null for every pair since.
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
    /** The number of the last CRL the server applied; below [crlNumber], one waits for upload. */
    var crlUploaded: Long = 0,
    var server: Server? = null,
)

const val KEYS_FILE = "keys.bin"
const val CA_FILE = "ca.json"
const val CA_ROOT_FILE = "ca_root.der"
/** The last CRL the CA signed, kept until a later one replaces it. */
const val CRL_FILE = "crl.der"
const val TLS_CERT_FILE = "tls-cert.pem"
const val TLS_KEY_FILE = "tls-key.pem"

/** What the server needs from the CA, in the names its configuration expects. */
val SERVER_FILES = listOf(CA_ROOT_FILE, TLS_CERT_FILE, TLS_KEY_FILE)

/** Everything a CA folder needs to be opened elsewhere with its passphrase. */
val BACKUP_FILES = listOf(KEYS_FILE, KDF_FILE, CA_FILE) + SERVER_FILES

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

const val KDF_FILE = "kdf.json"

fun Kdf.save(dir: File) = writeAtomically(File(dir, KDF_FILE), json.encodeToString(this))

fun loadKdf(dir: File): Kdf = json.decodeFromString(File(dir, KDF_FILE).readText())
