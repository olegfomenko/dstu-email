package ua.messenger.user

import java.io.File
import ua.messenger.protocol.EnrolmentRecord
import ua.messenger.protocol.EnrolmentState
import ua.messenger.protocol.FailInfo
import ua.messenger.protocol.InviteInfo
import ua.messenger.protocol.KeyStore
import ua.messenger.protocol.KeyUsage
import ua.messenger.protocol.PendingEnrolment
import ua.messenger.protocol.UserKeysInfo
import ua.messenger.protocol.answerChallenge
import ua.messenger.protocol.decodeEnrolmentAck
import ua.messenger.protocol.decodeFetchEnrolments
import ua.messenger.protocol.encodeEnrolmentMessage
import ua.messenger.protocol.encodeFetchEnrolments
import ua.messenger.protocol.enrolmentIdOf
import ua.messenger.protocol.generateUserKeys
import ua.messenger.protocol.nowSeconds
import ua.messenger.protocol.parseEnrolmentCode
import ua.messenger.protocol.readCertificates
import ua.messenger.protocol.readInvite
import ua.messenger.protocol.requestCertificates
import ua.messenger.protocol.tokens
import ua.messenger.protocol.userEnrolmentStatus
import ua.messenger.protocol.userIdText

private const val REQUEST = "/v1/enrolment/request"
private const val POP = "/v1/enrolment/pop"

/** Why the CA refused, in one plain sentence. */
fun refusal(info: FailInfo): String = when (info) {
    FailInfo.BAD_IDENTITY -> "The code did not match the invitation."
    FailInfo.BAD_MESSAGE_CHECK -> "The request could not be verified."
    FailInfo.POP_FAILED -> "The key check failed."
    else -> "The request was not accepted."
}

/** An invitation found by its code: what it says, and its DER for the requests. */
class Found(val code: ByteArray, val info: InviteInfo, val invite: ByteArray)

private fun UserKeysInfo.saved() =
    Keys(userId.toHexString(), sigKey.toHexString(), sigPoint.toHexString(), encKey.toHexString(), encPoint.toHexString())

private fun Keys.info() = UserKeysInfo(
    userId.hexToByteArray(), sigKey.hexToByteArray(), sigPoint.hexToByteArray(), encKey.hexToByteArray(), encPoint.hexToByteArray(),
)

private fun PendingEnrolment.saved() = Sent(message.toHexString(), transactionId.toHexString(), senderNonce.toHexString())

private fun Sent.pending(id: ByteArray) =
    PendingEnrolment(id, message.hexToByteArray(), transactionId.hexToByteArray(), senderNonce.hexToByteArray())

/** *Fetch enrolments* for the one enrolment `id`; null when the server holds none. */
private fun fetch(http: Http, id: ByteArray): EnrolmentRecord? =
    decodeFetchEnrolments(http.post("/v1/enrolment/fetch", encodeFetchEnrolments(listOf(id))))
        .singleOrNull { it.enrolmentId.contentEquals(id) }

/**
 * The user side of 5.3 for the identity in `dir` until its certificates come: every message is
 * saved before it is submitted and submitted again, as saved, after a lost answer. The enrolment
 * ends issued ([issue]: the identity opens), or refused or expired ([end]: the keys go).
 */
class Enrolment private constructor(val dir: File, private val store: KeyStore, val pending: Pending) : AutoCloseable {
    companion object {
        /** 5.3.2: the invitation of the code `text` on the server, verified against `CA_root`. */
        fun find(server: ServerProfile, text: String): Found {
            val code = parseEnrolmentCode(text)
            val id = enrolmentIdOf(code)
            val record = Http(server.server).use { fetch(it, id) }
                ?: error("no invitation for this code: check the code, or ask your CA whether it expired")
            val info = readInvite(record.invite, server.caRoot.hexToByteArray())
            require(nowSeconds() < info.expiresAt) { "the invitation expired; ask your CA for a new one" }
            return Found(code, info, record.invite)
        }

        /**
         * 5.3.4 into the new folder `dir`: the key store made (on the one token plugged in, logged
         * in with `secret` as its PIN, else a file under `secret` as its passphrase), the keys
         * generated and the requests saved; nothing stays if that fails. The caller then submits
         * them with [submitRequests].
         */
        fun start(dir: File, server: ServerProfile, found: Found, token: Boolean, secret: String): Enrolment {
            require(dir.isAbsolute) { "choose the folder with Choose…" }
            require(isNewIdentityFolder(dir)) { "${dir.absolutePath} already holds an identity" }
            newFolder(dir)

            var store: KeyStore? = null
            var keys: UserKeysInfo? = null
            val pending = try {
                store = newStore(dir, token, secret)
                val k = generateUserKeys(store).also { keys = it }
                val first = requestCertificates(store, k, server.caRoot.hexToByteArray(), found.code, found.invite, nowSeconds())
                Pending(
                    server, found.info.enrolmentId.toHexString(), found.info.displayName, found.info.expiresAt.toLong(),
                    k.saved(), first = first.saved(),
                ).also { it.save(dir) }
            } catch (e: Exception) {
                store?.let { s ->
                    // keys on a token outlive the folder
                    keys?.let { runCatching { s.delete(it.sigKey); s.delete(it.encKey) } }
                    closeStore(dir, s)
                }
                removeIdentityFiles(dir)
                throw e
            }
            return Enrolment(dir, store, pending)
        }

        /**
         * The key store of a new identity in `dir`: on the one token plugged in, its serial number
         * kept, logged in with `secret` as its PIN; else a file under `secret` as its passphrase.
         */
        private fun newStore(dir: File, token: Boolean, secret: String): KeyStore {
            if (!token) return KeyStore.open(File(dir, KEYS_FILE).path, newKdf(dir, secret))
            val serial = synchronized(TOKEN_LOCK) { tokens(SISP11).singleOrNull()?.serial } ?: error("plug in exactly one token")
            File(dir, TOKEN_FILE).writeText(serial)
            return openStore(dir, secret)
        }

        /**
         * The enrolment in `dir`, opened with its passphrase or the token's PIN; its keys must be
         * there.
         */
        fun open(dir: File, secret: String): Enrolment {
            val pending = loadPending(dir)
            val store = openStore(dir, secret)
            try {
                val held = listOf(pending.keys.sigKey, pending.keys.encKey).all { store.publicPoint(it.hexToByteArray()) != null }
                require(held) { if (tokenSerial(dir) != null) "this token does not hold this identity's keys" else "the key store lost the keys" }
            } catch (e: Exception) {
                closeStore(dir, store)
                throw e
            }
            return Enrolment(dir, store, pending)
        }
    }

    /** The serial number of the token the keys are on; null for keys in a file. */
    val token = tokenSerial(dir)
    private val http = Http(pending.server.server)
    private val caRoot = pending.server.caRoot.hexToByteArray()
    private val id = pending.enrolmentId.hexToByteArray()
    /** The store went to the opened identity. */
    private var handedOver = false

    /** A saved message submitted to `path`; the server must store it for this enrolment. */
    private fun submit(path: String, sent: Sent?) {
        val message = sent ?: error("no message saved")
        val ack = decodeEnrolmentAck(http.post(path, encodeEnrolmentMessage(id, message.message.hexToByteArray())))
        check(ack.contentEquals(id)) { "the server stored another enrolment" }
        if (pending.requestedAt == null) {
            pending.requestedAt = nowSeconds().toLong()
            pending.save(dir)
        }
    }

    /** 5.3.4: the saved requests submitted; after a failure, [check] submits them again. */
    fun submitRequests() = submit(REQUEST, pending.first)

    /**
     * Where the enrolment stands, after what the app does on its own: lost messages submitted
     * again, and the challenge answered (5.3.6) once the CA approved. `Issued`, `Rejected` and
     * `Expired` are for the caller to end the enrolment with [issue] or [end].
     */
    fun check(): EnrolmentState {
        val now = nowSeconds()
        val record = fetch(http, id)
            ?: return if (now.toLong() >= pending.expiresAt) EnrolmentState.Expired else error("the server holds no such enrolment")
        val first = pending.first ?: error("no requests saved")
        val state = userEnrolmentStatus(record, caRoot, id, first.message.hexToByteArray(), now)

        // the times the waiting screen shows, as first seen
        val requested = state != EnrolmentState.Invited && pending.requestedAt == null
        val approved = (state == EnrolmentState.Challenged || state == EnrolmentState.PopSubmitted) && pending.approvedAt == null
        if (requested) pending.requestedAt = now.toLong()
        if (approved) pending.approvedAt = now.toLong()
        if (requested || approved) pending.save(dir)

        return when (state) {
            EnrolmentState.Invited -> EnrolmentState.Requested.also { submit(REQUEST, first) }
            EnrolmentState.Challenged -> EnrolmentState.PopSubmitted.also { answer(record, first, now) }
            else -> state
        }
    }

    /** 5.3.6: the decrypted challenge, saved before it is submitted; a saved one is resubmitted. */
    private fun answer(record: EnrolmentRecord, first: Sent, now: ULong) {
        if (pending.second == null) {
            pending.second = answerChallenge(store, caRoot, pending.keys.info(), record, first.pending(id), now).saved()
            pending.save(dir)
        }
        submit(POP, pending.second)
    }

    /**
     * 5.3.7: the pair checked and kept, on the token too for a token identity, and the profile
     * written; the identity opens over the same store.
     */
    fun issue(): UserService {
        val record = fetch(http, id) ?: error("the server holds no such enrolment")
        val second = pending.second ?: error("no decrypted challenge saved")
        val pair = readCertificates(caRoot, pending.keys.info(), record, second.pending(id))

        if (token != null) {
            for ((usage, der) in listOf(KeyUsage.SIGN to pair.certSig, KeyUsage.DERIVE to pair.certEnc)) {
                // stored by an issuance that stopped before the profile was written
                val held = runCatching { store.certificate(usage).der }.getOrNull()
                if (held?.contentEquals(der) != true) store.storeCertificate(der)
            }
        }

        val s = pending.server
        checkedProfile(
            Profile(
                userIdText(pending.keys.userId.hexToByteArray()), pair.certSig.toHexString(), pair.certEnc.toHexString(),
                s.caRoot, s.server, s.serverId,
            ),
        ).save(dir)
        File(dir, ENROLMENT_FILE).delete()

        http.close()
        handedOver = true
        return UserService(dir, store)
    }

    /** The enrolment was refused or expired: the keys deleted, then the app's files in `dir`. */
    fun end() {
        store.delete(pending.keys.sigKey.hexToByteArray())
        store.delete(pending.keys.encKey.hexToByteArray())
        close()
        removeIdentityFiles(dir)
    }

    /** Whether the token is still plugged in; only for a token identity. */
    fun tokenPresent(): Boolean = store.tokenPresent()

    override fun close() {
        if (handedOver) return
        handedOver = true
        http.close()
        closeStore(dir, store)
    }
}
