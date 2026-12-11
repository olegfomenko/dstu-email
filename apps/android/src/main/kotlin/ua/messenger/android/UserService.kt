package ua.messenger.android

import java.io.File
import java.io.IOException
import java.net.URLConnection
import kotlin.concurrent.thread
import ua.messenger.protocol.FfiException
import ua.messenger.protocol.FileData
import ua.messenger.protocol.KeyStore
import ua.messenger.protocol.KeyUsage
import ua.messenger.protocol.ReceivedMessage
import ua.messenger.protocol.certificateInfo
import ua.messenger.protocol.composeMessage
import ua.messenger.protocol.decodeAuthResponse
import ua.messenger.protocol.decodeListMessages
import ua.messenger.protocol.decodeLookup
import ua.messenger.protocol.encodeAuthResponse
import ua.messenger.protocol.encodeFetchBlob
import ua.messenger.protocol.encodeFetchMessage
import ua.messenger.protocol.encodeGetChallenge
import ua.messenger.protocol.encodeListMessages
import ua.messenger.protocol.encodeLookup
import ua.messenger.protocol.nowSeconds
import ua.messenger.protocol.openAttachment
import ua.messenger.protocol.openMessage
import ua.messenger.protocol.uploadBlobPath
import ua.messenger.protocol.userIdFromText
import ua.messenger.protocol.userIdText
import ua.messenger.protocol.Contact as Pair

/** What a sync did: messages stored, the ones that failed 5.8.1 with the reason, more waiting. */
data class SyncResult(val received: Int, val failed: List<String>, val more: Boolean)

/** A message failed a check of 5.8.1 that the app runs itself; it is skipped for good. */
class Rejected(reason: String) : Exception(reason)

/** The largest clock offset accepted from the server, in seconds (5.12.1). */
private const val MAX_CLOCK_OFFSET = 3600L

/** OuterHeader.blobIds holds at most 32 (transport rule 9). */
private const val MAX_ATTACHMENTS = 32

/** TTL of 5.12.1: the server deletes a message this long after its date, and the app too (R7). */
const val TTL_SECONDS = 24 * 3600L

/** Mailbox pages one sync reads at most (100 entries each). */
private const val MAX_PAGES = 100

/** The server ended the session (`401 sessionInvalid`): the identity locks (5.5.3). */
class SessionEnded : IllegalStateException("the server ended the session")

/** `LogoutRequest ::= NULL`, as DER. */
private val LOGOUT_REQUEST = byteArrayOf(0x05, 0x00)

/** The largest `OuterEnvelope` and blob the server stores (transport rule 9). */
private const val MAX_MESSAGE = 1 shl 20
private const val MAX_BLOB = 64 shl 20

/**
 * The user role of 5.5 to 5.8 in local mode over the protocol bricks: authentication with the TLS
 * exporter, contacts by UserID, sending (submit, then the blobs), and the mailbox sync that opens
 * every new message at once, since 5.8.1 accepts a message only within the TTL of its date.
 */
class UserService internal constructor(val dir: File, private val store: KeyStore) : AutoCloseable {
    companion object {
        /**
         * The identity in `dir`, opened with its passphrase, or with the token's PIN for a token
         * identity. The token must hold exactly the two certificates of the profile, so that
         * another token cannot stand in for it, and their keys (5.2.15).
         */
        fun open(dir: File, secret: String): UserService {
            require(File(dir, PROFILE_FILE).exists()) { "${dir.absolutePath} holds no identity" }
            val store = openStore(dir, secret)
            return try {
                if (tokenSerial(dir) != null) requireOnToken(store, loadProfile(dir))
                UserService(dir, store)
            } catch (e: Exception) {
                closeStore(dir, store)
                throw e
            }
        }

        /** The token `store` holds exactly the profile's two certificates, and their keys. */
        private fun requireOnToken(store: KeyStore, profile: Profile) {
            val held = runCatching {
                listOf(KeyUsage.SIGN, KeyUsage.DERIVE).map { store.certificate(it).der.toHexString() }
            }.getOrNull()
            require(held == listOf(profile.certSig, profile.certEnc)) { "this token does not hold this identity" }

            val keys = listOf(profile.certSig, profile.certEnc).all {
                store.publicPoint(certificateInfo(it.hexToByteArray()).ski) != null
            }
            require(keys) { "the token holds the certificates but not their keys; contact your CA" }
        }
    }

    val profile = loadProfile(dir)
    val state = loadState(dir)
    /** The serial number of the token the keys are on; null for keys in a file. */
    val token = tokenSerial(dir)
    val displayName = certificateInfo(profile.certSig.hexToByteArray()).displayName ?: profile.userId
    private val certSig = profile.certSig.hexToByteArray()
    private val certEnc = profile.certEnc.hexToByteArray()
    private val caRoot = profile.caRoot.hexToByteArray()
    private val messagesDir = File(dir, "messages")
    private val http = Http(profile.server)
    private var authorization: String? = null
    private var clockOffset = 0L

    /** The server's clock, from the offset of the last authentication (transport rule 8). */
    private fun now(): ULong = (nowSeconds().toLong() + clockOffset).toULong()

    /** 5.5 on one connection: the challenge, then the response bound to its exporter value. */
    private fun authenticate(): String {
        val reply = try {
            http.authenticate(encodeGetChallenge(certSig)) { challenge, cb ->
                encodeAuthResponse(store, certSig, profile.serverId, challenge, cb)
            }
        } catch (e: ServerException) {
            throw explain(e)
        }
        val session = decodeAuthResponse(reply)
        val offset = session.serverTime.toLong() - nowSeconds().toLong()
        // a server that could move this clock at will could make expired certificates pass (5.1.1)
        check(kotlin.math.abs(offset) <= MAX_CLOCK_OFFSET) {
            "the server's clock differs from this computer's by more than an hour; check the clock"
        }
        clockOffset = offset
        return session.authorization.also { authorization = it }
    }

    /**
     * Runs `call` with the session, opened at the first call after the identity opened with its
     * PIN. A session the server ended (401) is not renewed here: the identity locks, and only the
     * PIN opens a new one (5.5.3, rule 7).
     */
    private fun <T> session(call: (String) -> T): T {
        val current = authorization ?: authenticate()
        return try {
            call(current)
        } catch (e: ServerException) {
            throw if (e.status == 401) SessionEnded() else explain(e)
        }
    }

    /**
     * senderRevoked is the API's answer, on any call, for a user the directory does not list;
     * userInactive, for one disabled after 90 days without signing in (4.6); authCooldown, to
     * authentication after repeated failures (5.5.2).
     */
    private fun explain(e: ServerException): Exception = when {
        e.status == 403 && e.reason == "SenderRevoked" -> IllegalStateException(
            "the server does not list this identity: its pair was not uploaded, or it was revoked or has expired",
            e,
        )
        e.status == 403 && e.reason == "UserInactive" -> IllegalStateException(
            "this identity was not used for 90 days and is disabled: ask your CA to enrol you again; you get a new UserID",
            e,
        )
        e.status == 403 && e.reason == "AuthCooldown" -> IllegalStateException(
            "too many failed sign-ins to this identity: the server refuses it for a while; try again later",
            e,
        )
        else -> e
    }

    /** The validated pairs of `userIds` (base32) the directory lists. */
    private fun lookup(userIds: List<String>): List<Pair> {
        val ids = userIds.map { userIdFromText(it) }
        val body = session { http.post("/v1/certificates/lookup", encodeLookup(ids), it) }
        return decodeLookup(body, ids, caRoot, now())
    }

    /** Adds the user `userId`, pasted with or without spaces, once the directory lists them. */
    fun addContact(userId: String): Contact {
        val id = userId.filter { !it.isWhitespace() }
        require(id != profile.userId) { "that is your own UserID" }
        val pair = lookup(listOf(id)).singleOrNull()
            ?: error("$id is not listed on the server: not uploaded yet, revoked, expired, or issued by another CA")
        val contact = Contact(id, pair.displayName)
        state.contacts.removeAll { it.userId == id }
        state.contacts.add(contact)
        state.save(dir)
        return contact
    }

    fun removeContact(userId: String) {
        state.contacts.removeAll { it.userId == userId }
        state.save(dir)
    }

    /** 5.7 to the users `to`, with their pairs looked up now: submit, then every blob. */
    fun send(to: List<String>, subject: String, body: String, files: List<File>) {
        require(files.size <= MAX_ATTACHMENTS) { "at most $MAX_ATTACHMENTS attachments" }
        files.firstOrNull { it.length() > MAX_BLOB }?.let { error("${it.name} is larger than 64 MiB") }

        val pairs = lookup(to)
        val missing = to - pairs.map { userIdText(it.userId) }.toSet()
        check(missing.isEmpty()) {
            val names = missing.map { id -> state.contacts.find { it.userId == id }?.displayName ?: id }
            "not listed on the server (revoked, expired, or issued by another CA): ${names.joinToString()}"
        }

        val attachments = files.map {
            FileData(it.name, URLConnection.guessContentTypeFromName(it.name) ?: "application/octet-stream", it.readBytes())
        }
        val out = composeMessage(store, certSig, certEnc, caRoot, now(), pairs, subject, body, attachments)

        session { http.post("/v1/messages", out.envelope, it) }
        try {
            for (blob in out.blobs) session { http.put(uploadBlobPath(blob.blobId), blob.data, it) }
        } catch (e: Exception) {
            // the server shows a message only once all its blobs are in
            throw IllegalStateException(
                "the message was submitted, but an attachment upload failed (${e.message}); it will not be " +
                    "delivered, send it again",
                e,
            )
        }
    }

    /**
     * Lists the mailbox from the cursor and opens every new message (5.8.1). A message that fails
     * a check, or is gone from the server, is reported and skipped; any other failure stops the
     * sync with the cursor where it was, so nothing is lost. At most [MAX_PAGES] pages a time.
     */
    fun sync(): SyncResult {
        var received = 0
        val failed = mutableListOf<String>()
        fun permanent(id: ByteArray, block: () -> Unit) {
            try {
                block()
            } catch (e: Rejected) {
                failed += "${id.toHexString()}: ${e.message}"
            } catch (e: ServerException) {
                if (e.status != 404) throw e // expired or not visible: gone for good
                failed += "${id.toHexString()}: ${e.message}"
            }
        }

        var pages = 0
        do {
            if (++pages > MAX_PAGES) return SyncResult(received, failed, more = true)
            val list = session { http.post("/v1/messages/list", encodeListMessages(state.cursor.toULong()), it) }
            val page = decodeListMessages(list)
            // a server that never moves the cursor on cannot keep the sync running
            if (page.more && page.cursor.toLong() <= state.cursor) throw IOException("the mailbox cursor did not advance")

            val opened = mutableListOf<ReceivedMessage>()
            for (entry in page.entries) permanent(entry.messageId) { fetch(entry.messageId)?.let { opened += it } }

            // check 11 for the whole page: one lookup per 64 senders
            val senders = opened.map { userIdText(it.sender) }.distinct()
            val directory = senders.chunked(64).flatMap { lookup(it) }.associateBy { userIdText(it.userId) }
            for (m in opened) permanent(m.messageId) { store(m, directory[userIdText(m.sender)]); received++ }

            state.cursor = page.cursor.toLong()
            state.save(dir)
        } while (page.more)
        return SyncResult(received, failed, more = false)
    }

    /** A stored message's file, by its hex `messageId`; its attachments go in the folder `id`. */
    private fun messageFile(id: String) = File(messagesDir, "$id.json")

    /** Checks 1 to 10 of one listed message; `null` if it was stored before (check 12). */
    private fun fetch(messageId: ByteArray): ReceivedMessage? {
        if (messageFile(messageId.toHexString()).exists()) return null
        val envelope = session { http.post("/v1/messages/fetch", encodeFetchMessage(messageId), it, MAX_MESSAGE) }
        val m = try {
            openMessage(store, certEnc, caRoot, now(), envelope)
        } catch (e: FfiException.Protocol) {
            throw Rejected(e.message ?: "checks 1 to 10 failed")
        }
        if (!m.messageId.contentEquals(messageId)) throw Rejected("the envelope is not the listed message")
        return m
    }

    /** Check 11 against the directory's pair of the sender, then the attachments; stores it. */
    private fun store(m: ReceivedMessage, listed: Pair?) {
        if (listed == null || !listed.certSig.contentEquals(m.senderCertSig)) throw Rejected("sender revoked")
        val id = m.messageId.toHexString()
        val attachments = storeAttachments(m, id)
        StoredMessage(
            id = id,
            from = userIdText(m.sender),
            fromName = m.senderName,
            to = m.to.map { userIdText(it) },
            date = m.date.toLong(),
            subject = m.subject,
            body = m.body,
            attachments = attachments,
            read = userIdText(m.sender) == profile.userId,
        ).save(messageFile(id))
    }

    /**
     * The attachments of `m`, fetched and opened into the folder `id`: a scratch folder first,
     * renamed into place once all of them are in.
     */
    private fun storeAttachments(m: ReceivedMessage, id: String): List<StoredAttachment> {
        val part = File(messagesDir, "$id.part").apply { deleteRecursively(); mkdirs() }
        val attachments = try {
            m.attachments.map { a ->
                val blob = session { http.post("/v1/blobs/fetch", encodeFetchBlob(a.blobId), it, MAX_BLOB) }
                val data = try {
                    openAttachment(a, blob)
                } catch (e: FfiException.Protocol) {
                    throw Rejected("attachment ${a.name}: ${e.message}")
                }
                // the index keeps names unique; the rest is a short, safe hint of the sender's name
                val name = "${a.index}-${a.name.replace(Regex("[^A-Za-z0-9._-]"), "_").take(60)}"
                File(part, name).writeBytes(data)
                StoredAttachment(a.name, a.mediaType, a.size.toLong(), name)
            }
        } catch (e: Exception) {
            part.deleteRecursively()
            throw e
        }

        val folder = File(messagesDir, id)
        folder.deleteRecursively()
        if (!part.renameTo(folder)) throw IOException("cannot store message $id")
        return attachments
    }

    /** Records that the user opened `m`, unless it was deleted meanwhile. */
    fun markRead(m: StoredMessage) {
        val file = messageFile(m.id)
        if (file.exists()) m.copy(read = true).save(file)
    }

    /** R7: local copies go once the TTL of their date passed, with their attachments; how many. */
    fun deleteExpired(): Int {
        val old = messages().filter { it.date + TTL_SECONDS <= now().toLong() }
        for (m in old) {
            if (!messageFile(m.id).delete()) throw IOException("cannot delete message ${m.id}")
            File(messagesDir, m.id).deleteRecursively()
        }
        return old.size
    }

    /** Every stored message, newest first; a file that cannot be read is left out. */
    fun messages(): List<StoredMessage> =
        messagesDir.listFiles { f -> f.extension == "json" }
            ?.mapNotNull { runCatching { loadMessage(it) }.getOrNull() }
            ?.sortedByDescending { it.date } ?: emptyList()

    fun attachmentFile(message: StoredMessage, attachment: StoredAttachment) =
        File(File(messagesDir, message.id), attachment.file)

    /** Whether the token is still plugged in; only for a token identity. */
    fun tokenPresent(): Boolean = store.tokenPresent()

    /**
     * Closes the key store at once and ends the session on the server (5.5.1) in the background,
     * so that an unreachable server holds nothing up; the desktop app, quitting, waits for it a
     * while. Best effort: a session the server does not hear of ends at its expiry.
     */
    override fun close() {
        val current = authorization
        authorization = null
        thread(name = CLOSING_THREAD) {
            if (current != null) runCatching { http.post("/v1/auth/logout", LOGOUT_REQUEST, current) }
            http.close()
        }
        closeStore(dir, store)
    }
}
