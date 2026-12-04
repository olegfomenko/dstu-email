package ua.messenger.ca

import java.io.File
import ua.messenger.protocol.CertPair
import ua.messenger.protocol.EnrolmentRecord
import ua.messenger.protocol.EnrolmentState
import ua.messenger.protocol.FfiException
import ua.messenger.protocol.KeyStore
import ua.messenger.protocol.RevocationReason
import ua.messenger.protocol.RevokedEntry
import ua.messenger.protocol.caEnrolmentStatus
import ua.messenger.protocol.caFingerprint
import ua.messenger.protocol.certificateInfo
import ua.messenger.protocol.challengeRequest
import ua.messenger.protocol.createCaRoot
import ua.messenger.protocol.createInvite
import ua.messenger.protocol.decodeEnrolmentAck
import ua.messenger.protocol.decodeFetchEnrolments
import ua.messenger.protocol.decodeUploadCertificatesResponse
import ua.messenger.protocol.decodeUploadCrlResponse
import ua.messenger.protocol.encodeEnrolmentMessage
import ua.messenger.protocol.encodeFetchEnrolments
import ua.messenger.protocol.encodeUploadCertificates
import ua.messenger.protocol.enrolmentCodeText
import ua.messenger.protocol.finishEnrolment
import ua.messenger.protocol.issueCrl
import ua.messenger.protocol.nowSeconds
import ua.messenger.protocol.rejectRequest
import ua.messenger.protocol.reviewRequest
import ua.messenger.protocol.userIdText
import ua.messenger.protocol.validityForDays

/** The token's PKCS #11 library: beside libprotocol in a packaged app, else the vendored one. */
val SISP11: String = System.getProperty("compose.application.resources.dir")?.let { File(it, "libsisp11.dylib").path }
    ?: System.getProperty("sisp11.path") ?: "libsisp11.dylib"

/**
 * Held around every use of [SISP11]: each call loads and finalizes the library, and two at once
 * (the token check polling while an initialization runs) would finalize it under the other.
 */
val TOKEN_LOCK = Any()

private const val DAY = 86_400UL

/** The most enrolments one *Fetch enrolments* names. */
private const val MAX_FETCH = 100

/** Where the CA posts its answers to the certification requests and to the decrypted challenge. */
private const val ANSWER = "/v1/enrolment/challenge"
private const val RESULT = "/v1/enrolment/result"

/** What a check of the open invitations found: where each stands, by `enrolmentId`; what failed. */
class Checked(val states: Map<String, EnrolmentState>, val errors: List<String>)

/**
 * The CA role of 5.3 and 5.4 in local mode over the protocol bricks: `CA_root` and its key in the
 * CA folder with the server's TLS certificate, the invitations with their codes in the key store,
 * and CRLs complete with every revocation so far.
 */
class CaService private constructor(val dir: File, private val store: KeyStore, val state: CaState) {
    companion object {
        /**
         * A new CA in `dir`: the server's TLS certificate for `serverName`, the key store under a
         * key derived from `passphrase`, `CA_root` named `name`, both valid for `days`, `ca.json`.
         */
        fun create(dir: File, passphrase: String, name: String, serverName: String, days: Int): CaService {
            require(isNew(dir)) { "${dir.absolutePath} already holds CA files" }
            require(name.isNotBlank()) { "the CA needs a name" }
            val kdf = Kdf.new()
            val wrappingKey = kdf.key(passphrase)
            var store: KeyStore? = null
            try {
                val tlsCert = generateTlsCertificate(dir, serverName, days)
                kdf.save(dir)
                val s = KeyStore.open(File(dir, KEYS_FILE).path, wrappingKey).also { store = it }
                val root = createCaRoot(s, name, validityForDays(days.toUInt()))
                File(dir, CA_ROOT_FILE).writeBytes(root.der)
                val state = CaState(root.keyId.toHexString(), serverName, tlsCert.toHexString())
                state.save(dir)
                return CaService(dir, s, state)
            } catch (e: Exception) {
                store?.close()
                // the folder held no CA files before, so whatever is there now is this attempt's
                (BACKUP_FILES + "$KEYS_FILE.lock").forEach { File(dir, it).delete() }
                throw e
            }
        }

        /** The CA in `dir`, its key store opened with `passphrase`. */
        fun open(dir: File, passphrase: String): CaService {
            // a missing store would open empty under any passphrase
            require(listOf(CA_FILE, KDF_FILE, KEYS_FILE, CA_ROOT_FILE).all { File(dir, it).exists() }) {
                "${dir.absolutePath} holds no complete CA"
            }
            val state = loadCaState(dir)
            val store = try {
                KeyStore.open(File(dir, KEYS_FILE).path, loadKdf(dir).key(passphrase))
            } catch (e: FfiException.Protocol) {
                throw IllegalArgumentException("wrong passphrase, or the key store is damaged or open elsewhere", e)
            }
            return try {
                CaService(dir, store, state)
            } catch (e: Exception) {
                store.close()
                throw e
            }
        }

        /** No file of a CA is in `dir`, so creating one there overwrites nothing. */
        fun isNew(dir: File) = (BACKUP_FILES + CRL_FILE).none { File(dir, it).exists() }
    }

    private val rootDer = File(dir, CA_ROOT_FILE).readBytes()
    private val keyId get() = state.keyId.hexToByteArray()
    private var http: Http? = null

    fun info() = certificateInfo(rootDer)

    /** The CA fingerprint users compare: the SKI of `CA_root` in base32, 52 characters. */
    fun fingerprint(): String = caFingerprint(rootDer)

    // ---- The server ----

    /** Checks the pinned TLS handshake with the server at `host:port`, then keeps it. */
    fun connect(host: String, port: Int) {
        val server = Server(host, port, state.tlsCert)
        try {
            Http(server).use { it.check() }
        } catch (e: javax.net.ssl.SSLHandshakeException) {
            throw IllegalStateException(
                "the server at $host:$port does not present this CA's TLS certificate; export the server files from " +
                    "this CA and restart the server",
                e,
            )
        }
        setServer(server)
    }

    fun setServer(server: Server?) {
        state.server = server
        state.save(dir)
        http?.close()
        http = null
    }

    private fun http(): Http = http ?: Http(state.server ?: error("no server configured")).also { http = it }

    /**
     * A CA call that stores: `POST path`. `400 invalid` mostly means the server runs with another
     * CA's `CA_root`.
     */
    private fun upload(path: String, body: ByteArray): ByteArray = try {
        http().postDer(path, body)
    } catch (e: ServerException) {
        if (e.status != 400 || e.reason != "Invalid") throw e
        throw IllegalStateException(
            "the server refused it as invalid: it probably runs with another CA's CA_root; export the server " +
                "files from this CA and restart the server",
            e,
        )
    }

    /** `ca_root.der`, `tls-cert.pem` and `tls-key.pem`, for the server's `env/`. */
    fun exportServerFiles(to: File) = copyFiles(SERVER_FILES, dir, to)

    /** The user server file for every user of this CA; needs the server's address. */
    fun exportUserServerFile(to: File) {
        val server = state.server ?: error("connect to the server first")
        writeServerFile(to, ServerProfile(server, state.serverName, rootDer.toHexString()))
    }

    /** A copy of the CA folder as it is now, opened elsewhere with the same passphrase. */
    fun backup(to: File) = copyFiles(BACKUP_FILES + listOfNotNull(CRL_FILE.takeIf { File(dir, it).exists() }), dir, to)

    // ---- Revocation (5.4) ----

    /**
     * 5.4: both certificates of each user go on the list; the next CRL, complete, as DER. The state
     * changes only once the CRL is signed; a user already revoked adds nothing.
     */
    fun revokeUsers(userIds: Collection<String>, reason: RevocationReason): ByteArray {
        val now = nowSeconds()
        val users = userIds.map { id -> state.issued.find { it.userId == id } ?: error("user $id was not issued by this CA") }
        val added = users.filter { !it.revoked }.flatMap { listOf(it.serialSig, it.serialEnc) }.distinct()
            .map { RevokedSerial(it, now.toLong(), reason.name) }

        val number = state.crlNumber + 1
        val entries = (state.revoked + added).map {
            RevokedEntry(it.serial.hexToByteArray(), it.revokedAt.toULong(), RevocationReason.valueOf(it.reason))
        }
        val crl = issueCrl(store, rootDer, keyId, number.toULong(), now, entries)

        // the register first: if the CRL file is then lost, the next CRL skips a number, which the
        // server accepts, instead of reusing one
        state.revoked.addAll(added)
        state.crlNumber = number
        users.forEach { it.revoked = true }
        state.save(dir)

        // kept on disk, so a failed upload or a closed app does not lose it
        writeAtomically(File(dir, CRL_FILE), crl)
        return crl
    }

    /** The last CRL signed, if any. */
    fun storedCrl(): ByteArray? = File(dir, CRL_FILE).takeIf { it.exists() }?.readBytes()

    /** *CA upload CRL*; the users the server removed, as base32 text. */
    fun uploadCrl(crl: ByteArray): List<String> {
        val result = decodeUploadCrlResponse(upload("/v1/crl", crl))
        state.crlUploaded = maxOf(state.crlUploaded, result.crlNumber.toLong())
        state.crlUploadedAt = nowSeconds().toLong()
        state.save(dir)
        return result.removed.map { userIdText(it) }
    }

    // ---- Enrolment (5.3) ----

    /**
     * 5.3.2: an invitation for `displayName`, open for `inviteDays`, for certificates valid for
     * `certDays`; registered on the server before the code is shown. The code stays in the key
     * store until the enrolment ends. Returns the invitation and the code as the person types it.
     */
    fun invite(displayName: String, inviteDays: Int, certDays: Int): Pair<Invitation, String> {
        require(displayName.isNotBlank()) { "the invitation needs a display name" }
        require(inviteDays in 1..7) { "an invitation is valid for 1 to 7 days" }
        require(certDays > 0) { "certificates need a validity of at least a day" }

        val now = nowSeconds()
        val expiresAt = now + inviteDays.toULong() * DAY
        val new = createInvite(store, rootDer, keyId, displayName, certDays.toUInt(), expiresAt, now)
        val invitation = Invitation(new.enrolmentId.toHexString(), displayName, certDays, expiresAt.toLong(), now.toLong())

        store.putSecret(invitation.codeName, new.code)
        try {
            val ack = decodeEnrolmentAck(upload("/v1/invites", new.invite))
            check(ack.contentEquals(new.enrolmentId)) { "the server registered another invitation" }
        } catch (e: Exception) {
            // never shown, so never used
            store.deleteSecret(invitation.codeName)
            throw e
        }

        state.invitations.add(invitation)
        state.save(dir)
        return invitation to enrolmentCodeText(new.code)
    }

    /** The code of an open invitation as the person types it, 26 characters; null once it ended. */
    fun codeText(enrolmentId: String): String? = store.secret(invitation(enrolmentId).codeName)?.let { enrolmentCodeText(it) }

    /**
     * Where every open invitation stands, after what the CA does on its own (5.3): a lost answer
     * is posted again, a decrypted challenge is answered (5.3.7: the pair issued and listed, then
     * the response posted), and an ended enrolment is closed, its code and `y` removed. One
     * enrolment's failure does not stop the others.
     */
    fun check(): Checked {
        val now = nowSeconds()
        val open = state.invitations.filter { it.outcome == null }
        val records = fetch(open)

        val states = mutableMapOf<String, EnrolmentState>()
        val errors = mutableListOf<String>()
        for (inv in open) {
            try {
                val record = records[inv.enrolmentId]
                if (record == null) {
                    // registered before the code was shown; the server drops it only once expired
                    if (now.toLong() >= inv.expiresAt) end(inv, Outcome.EXPIRED)
                    continue
                }
                states[inv.enrolmentId] = step(inv, record, now)
            } catch (e: Exception) {
                errors += "${inv.displayName}: ${e.message ?: e}"
            }
        }
        return Checked(states, errors)
    }

    /** One enrolment's state, and what the CA does on its own at it. */
    private fun step(inv: Invitation, record: EnrolmentRecord, now: ULong): EnrolmentState {
        val status = caEnrolmentStatus(record, rootDer, code(inv), now)
        // the requests arrived: the code is used
        if (status != EnrolmentState.Invited && status != EnrolmentState.Expired && !inv.used) {
            inv.used = true
            inv.requestedAt = now.toLong()
            state.save(dir)
        }

        when (status) {
            EnrolmentState.Requested -> inv.answer?.let { post(ANSWER, inv, it) }
            EnrolmentState.PopSubmitted -> finish(inv, record, now)
            EnrolmentState.Issued -> end(inv, Outcome.ISSUED)
            is EnrolmentState.Rejected -> end(inv, Outcome.REJECTED)
            EnrolmentState.Expired -> end(inv, Outcome.EXPIRED)
            else -> {}
        }
        return status
    }

    /**
     * 5.3.5: the six checks of the certification requests. The user they name when all pass;
     * [FfiException.Rejected] naming the first that failed.
     */
    fun review(enrolmentId: String) = invitation(enrolmentId).let { reviewRequest(rootDer, code(it), record(it), nowSeconds()) }

    /**
     * 5.3.5 after the operator approved: the challenge, with `y` kept in the key store, saved
     * before it is posted; a lost answer is posted again with the same bytes.
     */
    fun approve(enrolmentId: String) = answer(invitation(enrolmentId)) { inv ->
        val challenge = challengeRequest(store, rootDer, keyId, code(inv), record(inv), nowSeconds())
        store.putSecret(inv.yName, challenge.y)
        challenge.response
    }

    /** 5.3.5: the refusal, with the `failInfo` of the first failed check or `badRequest`. */
    fun reject(enrolmentId: String) = answer(invitation(enrolmentId)) { inv ->
        rejectRequest(store, rootDer, keyId, code(inv), record(inv), nowSeconds())
    }

    /** The answer to the requests: the saved one, else one `make`s, saved before it is posted. */
    private fun answer(inv: Invitation, make: (Invitation) -> ByteArray) {
        val answer = inv.answer ?: make(inv).toHexString().also {
            inv.answer = it
            state.save(dir)
        }
        post(ANSWER, inv, answer)
    }

    /**
     * 5.3.7 on its own: the decrypted challenge checked against `y`, then the pair issued (added
     * to the register) or the refusal, saved before anything is sent; the pair is listed before
     * the response is posted.
     */
    private fun finish(inv: Invitation, record: EnrolmentRecord, now: ULong) {
        val result = inv.result ?: run {
            val y = store.secret(inv.yName) ?: error("the challenge's y is gone")
            val finished = finishEnrolment(store, rootDer, keyId, code(inv), y, record, now)
            finished.pair?.let { register(inv, it) }
            finished.response.toHexString().also {
                inv.result = it
                state.save(dir)
            }
        }

        state.issued.find { it.userId == inv.userId && !it.listed }?.let { list(it) }
        post(RESULT, inv, result)
    }

    /** The issued pair in the register, not listed yet; saved with the result by the caller. */
    private fun register(inv: Invitation, pair: CertPair) {
        val sig = certificateInfo(pair.certSig)
        val userId = userIdText(sig.userId ?: error("no UserID in the certificate"))
        state.issued += IssuedUser(
            userId, inv.displayName, sig.serial.toHexString(), certificateInfo(pair.certEnc).serial.toHexString(),
            sig.notAfter.toLong(), certSig = pair.certSig.toHexString(), certEnc = pair.certEnc.toHexString(),
            listed = false,
        )
        inv.userId = userId
    }

    /** *CA upload certificates* for a pair this CA issued: the user listed in the directory. */
    fun list(user: IssuedUser) {
        val sig = user.certSig ?: error("no certificates kept for ${user.displayName}")
        val enc = user.certEnc ?: error("no certificates kept for ${user.displayName}")
        val body = encodeUploadCertificates(sig.hexToByteArray(), enc.hexToByteArray())
        val listed = decodeUploadCertificatesResponse(upload("/v1/certificates", body))
        check(userIdText(listed) == user.userId) { "the server listed another UserID" }
        user.listed = true
        state.save(dir)
    }

    /** The enrolment ended: the outcome kept, the code and `y` removed. */
    private fun end(inv: Invitation, outcome: Outcome) {
        inv.outcome = outcome
        state.save(dir)
        store.deleteSecret(inv.codeName)
        store.deleteSecret(inv.yName)
    }

    private fun invitation(enrolmentId: String) =
        state.invitations.find { it.enrolmentId == enrolmentId } ?: error("no invitation $enrolmentId")

    private fun code(inv: Invitation) = store.secret(inv.codeName) ?: error("the code of the invitation is gone")

    /** *Fetch enrolments* for `invitations`, by `enrolmentId`; unregistered ones are absent. */
    private fun fetch(invitations: List<Invitation>): Map<String, EnrolmentRecord> =
        invitations.chunked(MAX_FETCH).flatMap { batch ->
            val body = encodeFetchEnrolments(batch.map { it.enrolmentId.hexToByteArray() })
            decodeFetchEnrolments(http().postDer("/v1/enrolment/fetch", body))
        }.associateBy { it.enrolmentId.toHexString() }

    private fun record(inv: Invitation) = fetch(listOf(inv))[inv.enrolmentId] ?: error("the server holds no such enrolment")

    /** One of the CA's `PKIResponse`s posted to `path`, as saved (hex). */
    private fun post(path: String, inv: Invitation, message: String) {
        val id = inv.enrolmentId.hexToByteArray()
        val body = encodeEnrolmentMessage(id, message.hexToByteArray())
        check(decodeEnrolmentAck(upload(path, body)).contentEquals(id)) { "the server stored another enrolment" }
    }

    fun close() {
        http?.close()
        store.close()
    }
}
