package ua.messenger.android

import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.util.zip.ZipFile
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import ua.messenger.protocol.FfiException
import ua.messenger.protocol.KeyStore
import ua.messenger.protocol.Kind
import ua.messenger.protocol.certificateInfo
import ua.messenger.protocol.deriveWrappingKey
import ua.messenger.protocol.nowSeconds
import ua.messenger.protocol.randomWrappingKey
import ua.messenger.protocol.userIdText
import ua.messenger.protocol.validateUserCertificate

// A copy of the macOS user app's Files.kt, for Android: the identity folder is the app's own
// (Context.filesDir/identity), one identity per install.
//
// What the user app keeps on disk, in an owner-only identity folder: `keys.bin`
// and `kdf.json`, or for a token identity `token` (the token's serial number) instead;
// `enrolment.json` while the enrolment of 5.3 runs, then `profile.json`; `state.json` (contacts,
// mailbox cursor), and the received messages, decrypted, in `messages/`. Bytes in JSON are hex.

const val KEYS_FILE = "keys.bin"
const val KDF_FILE = "kdf.json"
/** In a token identity's folder: the serial number of the token its keys are on. */
const val TOKEN_FILE = "token"
const val ENROLMENT_FILE = "enrolment.json"
const val PROFILE_FILE = "profile.json"
const val STATE_FILE = "state.json"

/** The server file the CA gives every user: a zip of [SERVER_PROFILE_FILE]. */
const val SERVER_EXTENSION = "uaid"
const val SERVER_PROFILE_FILE = "server.json"

/** The most the server file's entry may hold; it is a few KiB. */
private const val MAX_ENTRY = 1 shl 20

/** PBKDF2 iterations of a new key store's passphrase. */
private const val KDF_ITERATIONS = 600_000

/** A host name or address the transport may put into a URL and a `Host` header. */
private val HOST = Regex("[A-Za-z0-9.:-]{1,253}")

/** What an identity folder holds; a folder with none of them can take a new identity. */
private val IDENTITY_FILES =
    listOf(KEYS_FILE, "$KEYS_FILE.lock", PROFILE_FILE, ENROLMENT_FILE, KDF_FILE, TOKEN_FILE, STATE_FILE, "messages")

private val json = Json { prettyPrint = true; ignoreUnknownKeys = true }

// ---- What the files hold ----

/** How the key store's wrapping key comes from its passphrase: PBKDF2-HMAC-Kupyna-256. */
@Serializable
data class Kdf(val salt: String, val iterations: Int) {
    fun key(passphrase: String): ByteArray {
        require(iterations > 0) { "bad key derivation parameters" }
        return deriveWrappingKey(passphrase, salt.hexToByteArray(), iterations.toUInt())
    }
}

/** Where the server is and the DER of its TLS certificate, pinned. */
@Serializable
data class Server(val host: String, val port: Int, val pinnedCert: String)

/** The identity the CA issued: the pair, the CA to pin, the server to talk to. */
@Serializable
data class Profile(
    val userId: String,
    val certSig: String,
    val certEnc: String,
    val caRoot: String,
    val server: Server,
    /** The server's DNS name, `serverId` of its challenge (5.5). */
    val serverId: String,
)

/** What the server file holds: where the server is, its name, and the CA to pin. */
@Serializable
data class ServerProfile(val server: Server, val serverId: String, val caRoot: String)

/** The user's key pairs of 5.3.4 as the FFI names them, hex. */
@Serializable
data class Keys(val userId: String, val sigKey: String, val sigPoint: String, val encKey: String, val encPoint: String)

/** A message the app sent, and the exchange values it keeps until the CA's answer, hex. */
@Serializable
data class Sent(val message: String, val transactionId: String, val senderNonce: String)

/** An enrolment the app runs (5.3): what it needs from the start until the certificates come. */
@Serializable
data class Pending(
    val server: ServerProfile,
    val enrolmentId: String,
    val displayName: String,
    val expiresAt: Long,
    val keys: Keys,
    var first: Sent? = null,
    var second: Sent? = null,
    /** When the server stored the requests, and when the app saw the CA's approval. */
    var requestedAt: Long? = null,
    var approvedAt: Long? = null,
)

@Serializable
data class Contact(val userId: String, val displayName: String)

@Serializable
data class UserState(val contacts: MutableList<Contact> = mutableListOf(), var cursor: Long = 0)

@Serializable
data class StoredAttachment(val name: String, val mediaType: String, val size: Long, val file: String)

/** A message that passed every check of 5.8.1, as received. */
@Serializable
data class StoredMessage(
    val id: String,
    val from: String,
    val fromName: String,
    val to: List<String>,
    val date: Long,
    val subject: String,
    val body: String,
    val attachments: List<StoredAttachment>,
    /** Opened by the user; the user's own messages are read from the start. */
    val read: Boolean = false,
)

// ---- The identity folder ----

/** Creates `dir`, owner-only. */
fun newFolder(dir: File) {
    dir.mkdirs()
    Files.setPosixFilePermissions(dir.toPath(), PosixFilePermissions.fromString("rwx------"))
}

fun isNewIdentityFolder(dir: File) = IDENTITY_FILES.none { File(dir, it).exists() }

/** Whether `dir` holds an identity whose enrolment has not ended. */
fun isPending(dir: File) = File(dir, ENROLMENT_FILE).isFile && !File(dir, PROFILE_FILE).exists()

/** The serial number of the token whose identity `dir` holds; null for keys in a file. */
fun tokenSerial(dir: File): String? = File(dir, TOKEN_FILE).takeIf { it.isFile }?.readText()?.trim()

/** Removes what the app wrote into `dir`, and only that: the folder itself is the user's. */
fun removeIdentityFiles(dir: File) = IDENTITY_FILES.forEach { File(dir, it).deleteRecursively() }

/** A new key derivation for a passphrase, written to `dir`, and the wrapping key it gives. */
fun newKdf(dir: File, passphrase: String): ByteArray {
    val kdf = Kdf(randomWrappingKey().toHexString(), KDF_ITERATIONS)
    writeAtomically(File(dir, KDF_FILE), json.encodeToString(kdf))
    return kdf.key(passphrase)
}

/** The wrapping key of the key store in `dir` from its `passphrase`. */
fun folderKey(dir: File, passphrase: String): ByteArray =
    json.decodeFromString<Kdf>(File(dir, KDF_FILE).readText()).key(passphrase)

/**
 * The key store of the identity in `dir`: the token plugged in, logged in with `secret` as its
 * PIN, for a token identity; else the file under the key from `secret` as its passphrase.
 */
fun openStore(dir: File, secret: String): KeyStore {
    if (tokenSerial(dir) != null) {
        return synchronized(TOKEN_LOCK) {
            try {
                Usb.open()
                KeyStore.token(SISP11, secret)
            } catch (e: FfiException) {
                throw IllegalArgumentException(tokenMessage(e), e)
            }
        }
    }
    // a missing store would open empty under any passphrase
    require(File(dir, KEYS_FILE).exists() && File(dir, KDF_FILE).exists()) { "${dir.absolutePath} holds no identity" }
    return try {
        KeyStore.open(File(dir, KEYS_FILE).path, folderKey(dir, secret))
    } catch (e: FfiException.Protocol) {
        throw IllegalArgumentException("wrong passphrase, or the key store is damaged or open elsewhere", e)
    }
}

/**
 * Closes the store of `dir`: a token store finalizes the library, which must not overlap another
 * window's use.
 */
fun closeStore(dir: File, store: KeyStore) {
    if (tokenSerial(dir) == null) return store.close()
    synchronized(TOKEN_LOCK) {
        store.close()
        Usb.close()
    }
}

// ---- Reading and writing ----

/** Writes the file whole, replacing it atomically. */
fun writeAtomically(file: File, text: String) {
    file.parentFile?.mkdirs()
    val tmp = File(file.parentFile, file.name + ".tmp")
    tmp.writeText(text)
    if (!tmp.renameTo(file)) error("cannot replace ${file.absolutePath}")
}

fun loadPending(dir: File): Pending = json.decodeFromString(File(dir, ENROLMENT_FILE).readText())

fun Pending.save(dir: File) = writeAtomically(File(dir, ENROLMENT_FILE), json.encodeToString(this))

fun loadProfile(dir: File): Profile = json.decodeFromString(File(dir, PROFILE_FILE).readText())

fun Profile.save(dir: File) = writeAtomically(File(dir, PROFILE_FILE), json.encodeToString(this))

fun loadState(dir: File): UserState =
    File(dir, STATE_FILE).takeIf { it.exists() }?.let { json.decodeFromString<UserState>(it.readText()) } ?: UserState()

fun UserState.save(dir: File) = writeAtomically(File(dir, STATE_FILE), json.encodeToString(this))

fun loadMessage(file: File): StoredMessage = json.decodeFromString(file.readText())

fun StoredMessage.save(file: File) = writeAtomically(file, json.encodeToString(this))

// ---- Checks ----

/** The server's host must be a plain host name or address. */
private fun requireAddress(server: Server) =
    require(HOST.matches(server.host) && server.port in 1..65535) { "bad server address" }

/**
 * The server file `file` the CA gave: its one entry, at most 1 MiB, read; the host must be a
 * plain host name or address and `CA_root` a certificate. The user checks the CA by its
 * fingerprint.
 */
fun readServerFile(file: File): ServerProfile = ZipFile(file).use { zip ->
    val e = zip.getEntry(SERVER_PROFILE_FILE) ?: error("${file.name} is not a server file")
    val bytes = zip.getInputStream(e).use { it.readAtMost(MAX_ENTRY + 1) }
    require(bytes.size <= MAX_ENTRY) { "${file.name}: $SERVER_PROFILE_FILE too large" }

    val profile: ServerProfile = json.decodeFromString(bytes.decodeToString())
    requireAddress(profile.server)
    certificateInfo(profile.caRoot.hexToByteArray())
    profile
}

/**
 * `profile` refused unless both certificates are valid against its `CA_root`, its `userId` is
 * theirs, and its server host is a plain host name or address.
 */
fun checkedProfile(profile: Profile): Profile {
    requireAddress(profile.server)

    val ca = profile.caRoot.hexToByteArray()
    validateUserCertificate(profile.certSig.hexToByteArray(), Kind.USER_SIG, ca, nowSeconds())
    validateUserCertificate(profile.certEnc.hexToByteArray(), Kind.USER_ENC, ca, nowSeconds())

    val owners = listOf(profile.certSig, profile.certEnc).map { c ->
        certificateInfo(c.hexToByteArray()).userId?.let { userIdText(it) }
    }
    require(owners.all { it == profile.userId }) { "the profile's UserID is not its certificates'" }
    return profile
}
