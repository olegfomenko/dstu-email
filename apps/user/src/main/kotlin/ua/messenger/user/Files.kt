package ua.messenger.user

import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.util.zip.ZipFile
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import ua.messenger.protocol.Kind
import ua.messenger.protocol.certificateInfo
import ua.messenger.protocol.deriveWrappingKey
import ua.messenger.protocol.nowSeconds
import ua.messenger.protocol.profileTagMatches
import ua.messenger.protocol.userIdText
import ua.messenger.protocol.validateUserCertificate

/**
 * What the user app keeps on disk, in an owner-only identity folder the user chooses: `keys.bin`,
 * `profile.json` and `kdf.json` from the identity file, or for a token identity `profile.json` from
 * the handover file and `token` (the token's serial number) instead; `state.json` (contacts,
 * mailbox cursor), and the received messages, decrypted, in `messages/`. Bytes in JSON are hex.
 */
private val json = Json { prettyPrint = true; ignoreUnknownKeys = true }

const val KEYS_FILE = "keys.bin"
const val PROFILE_FILE = "profile.json"
const val STATE_FILE = "state.json"
const val IDENTITY_EXTENSION = "uaid"
const val PROFILE_TAG_FILE = "profile.tag"
/** In a token identity's folder: the serial number of the token its keys are on. */
const val TOKEN_FILE = "token"

/** The most an identity file's entry may hold; `keys.bin` and `profile.json` are a few KiB. */
private const val MAX_IDENTITY_ENTRY = 1 shl 20

/** How the identity file's wrapping key comes from its passphrase: PBKDF2-HMAC-Kupyna-256. */
@Serializable
data class Kdf(val salt: String, val iterations: Int)

const val KDF_FILE = "kdf.json"

/** One entry of an identity file, at most 1 MiB. */
private fun ZipFile.entry(file: File, name: String): ByteArray {
    val e = getEntry(name) ?: error("${file.name} is not an identity file")
    val bytes = getInputStream(e).use { it.readNBytes(MAX_IDENTITY_ENTRY + 1) }
    require(bytes.size <= MAX_IDENTITY_ENTRY) { "${file.name}: $name too large" }
    return bytes
}

/**
 * The wrapping key of the identity file `file` from its `passphrase`, with the salt and iteration
 * count the file carries; a wrong passphrase gives a key the file's tag then refuses.
 */
fun identityKey(file: File, passphrase: String): ByteArray = ZipFile(file).use { zip ->
    require(zip.getEntry(KEYS_FILE) != null) {
        "${file.name} is a token's handover file: import it with From a token…"
    }
    requireNotNull(zip.getEntry(KDF_FILE)) {
        "${file.name} has no passphrase: it was made by an older CA app; enrol the user again"
    }
    kdfKey(zip.entry(file, KDF_FILE), passphrase)
}

/** The wrapping key of the imported identity in `dir` from its `passphrase`. */
fun folderKey(dir: File, passphrase: String): ByteArray = kdfKey(File(dir, KDF_FILE).readBytes(), passphrase)

private fun kdfKey(kdfJson: ByteArray, passphrase: String): ByteArray {
    val kdf: Kdf = json.decodeFromString(kdfJson.decodeToString())
    require(kdf.iterations > 0) { "bad key derivation parameters" }
    return deriveWrappingKey(passphrase, kdf.salt.hexToByteArray(), kdf.iterations.toUInt())
}

/** A host name or address the transport may put into a URL and a `Host` header. */
private val HOST = Regex("[A-Za-z0-9.:-]{1,253}")

/** What an identity folder holds; a folder with none of them can take a new identity. */
private val IDENTITY_FILES = listOf(KEYS_FILE, "$KEYS_FILE.lock", PROFILE_FILE, KDF_FILE, TOKEN_FILE, STATE_FILE, "messages")

/** The serial number of the token whose identity `dir` holds; null for an identity file. */
fun tokenSerial(dir: File): String? = File(dir, TOKEN_FILE).takeIf { it.isFile }?.readText()?.trim()

fun isNewIdentityFolder(dir: File) = IDENTITY_FILES.none { File(dir, it).exists() }

/** Removes what an import wrote into `dir`, and only that: the folder itself is the user's. */
fun removeIdentityFiles(dir: File) = IDENTITY_FILES.forEach { File(dir, it).deleteRecursively() }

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

/** Writes the file whole, replacing it atomically. */
fun writeAtomically(file: File, text: String) {
    file.parentFile?.mkdirs()
    val tmp = File(file.parentFile, file.name + ".tmp")
    tmp.writeText(text)
    if (!tmp.renameTo(file)) error("cannot replace ${file.absolutePath}")
}

fun ownerOnly(file: File) {
    Files.setPosixFilePermissions(file.toPath(), PosixFilePermissions.fromString("rw-------"))
}

fun loadProfile(dir: File): Profile = json.decodeFromString(File(dir, PROFILE_FILE).readText())

fun loadState(dir: File): UserState =
    File(dir, STATE_FILE).takeIf { it.exists() }?.let { json.decodeFromString<UserState>(it.readText()) } ?: UserState()

fun UserState.save(dir: File) = writeAtomically(File(dir, STATE_FILE), json.encodeToString(this))

fun StoredMessage.save(file: File) = writeAtomically(file, json.encodeToString(this))

fun loadMessage(file: File): StoredMessage = json.decodeFromString(file.readText())

/**
 * Unpacks the identity file `file` (a zip of `keys.bin`, `profile.json`, `profile.tag` and
 * `kdf.json`) into the folder `dir`, which must hold no identity yet and is made owner-only; only
 * those entries are read, each at most 1 MiB. Before anything is written: the profile's tag must verify under `wrappingKey`, so
 * its `CA_root` and server pin are the CA's; both certificates must be valid against that root;
 * `userId` must be their UserID; the server host must be a plain host name or address.
 */
fun unpackIdentity(dir: File, file: File, wrappingKey: ByteArray): Unit = ZipFile(file).use { zip ->
    require(dir.isAbsolute) { "choose the folder with Choose…" }
    require(isNewIdentityFolder(dir)) { "${dir.absolutePath} already holds an identity" }
    fun entry(name: String) = zip.entry(file, name)
    val keys = entry(KEYS_FILE)
    val profileBytes = entry(PROFILE_FILE)
    require(profileTagMatches(wrappingKey, profileBytes, entry(PROFILE_TAG_FILE))) {
        "wrong passphrase, or the identity file was changed"
    }
    checkedProfile(profileBytes)
    newFolder(dir)
    File(dir, KEYS_FILE).apply { writeBytes(ByteArray(0)); ownerOnly(this); writeBytes(keys) }
    File(dir, PROFILE_FILE).writeBytes(profileBytes)
    File(dir, KDF_FILE).writeBytes(entry(KDF_FILE))
}

/**
 * Unpacks a token's handover file (`profile.json` alone) into the new folder `dir`, with `serial`,
 * the token's serial number, beside it. The profile is checked as [unpackIdentity] checks it, but
 * has no tag: the caller then requires the token to hold exactly its two certificates.
 */
fun unpackHandover(dir: File, file: File, serial: String): Unit = ZipFile(file).use { zip ->
    require(dir.isAbsolute) { "choose the folder with Choose…" }
    require(isNewIdentityFolder(dir)) { "${dir.absolutePath} already holds an identity" }
    require(zip.getEntry(KEYS_FILE) == null) { "${file.name} holds keys: import it as an identity file" }
    val profileBytes = zip.entry(file, PROFILE_FILE)
    checkedProfile(profileBytes)
    newFolder(dir)
    File(dir, PROFILE_FILE).writeBytes(profileBytes)
    File(dir, TOKEN_FILE).writeText(serial)
}

/**
 * The profile in `bytes`, refused unless both certificates are valid against its `CA_root`, its
 * `userId` is theirs, and its server host is a plain host name or address.
 */
private fun checkedProfile(bytes: ByteArray): Profile {
    val profile: Profile = json.decodeFromString(bytes.decodeToString())
    require(HOST.matches(profile.server.host) && profile.server.port in 1..65535) { "bad server address" }
    val ca = profile.caRoot.hexToByteArray()
    validateUserCertificate(profile.certSig.hexToByteArray(), Kind.USER_SIG, ca, nowSeconds())
    validateUserCertificate(profile.certEnc.hexToByteArray(), Kind.USER_ENC, ca, nowSeconds())
    val owners = listOf(profile.certSig, profile.certEnc).map { c ->
        certificateInfo(c.hexToByteArray()).userId?.let { userIdText(it) }
    }
    require(owners.all { it == profile.userId }) { "the profile's UserID is not its certificates'" }
    return profile
}

/** Creates `dir`, owner-only. */
private fun newFolder(dir: File) {
    dir.mkdirs()
    Files.setPosixFilePermissions(dir.toPath(), PosixFilePermissions.fromString("rwx------"))
}
