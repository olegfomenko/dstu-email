package ua.messenger.ca

import java.io.File
import ua.messenger.protocol.KeyStore
import ua.messenger.protocol.RevocationReason
import ua.messenger.protocol.RevokedEntry
import ua.messenger.protocol.certificateInfo
import ua.messenger.protocol.certificateRequest
import ua.messenger.protocol.createCaRoot
import ua.messenger.protocol.decodeUploadCertificatesResponse
import ua.messenger.protocol.decodeUploadCrlResponse
import ua.messenger.protocol.encKeyBinding
import ua.messenger.protocol.encodeUploadCertificates
import ua.messenger.protocol.generateUserKeys
import ua.messenger.protocol.issueCrl
import ua.messenger.protocol.issuePair
import ua.messenger.protocol.nowSeconds
import ua.messenger.protocol.popAnswer
import ua.messenger.protocol.popCheck
import ua.messenger.protocol.popStart
import ua.messenger.protocol.userIdText
import ua.messenger.protocol.validityForDays

/**
 * The CA role of 5.3 and 5.4 in local mode over the protocol bricks: `CA_root` and its key in the
 * CA folder with the server's TLS certificate, enrolment that drives both the CA's and the new
 * user's key store in one process, CRLs complete with every revocation so far, and the two uploads
 * of transport rule 6.
 */
class CaService private constructor(val dir: File, private val store: KeyStore, val state: CaState) {
    companion object {
        /**
         * A new CA in `dir`: the server's TLS certificate for `serverName`, the key store under
         * `wrappingKey`, `CA_root` named `name`, both valid for `days`, and `ca.json`.
         */
        fun create(dir: File, wrappingKey: ByteArray, name: String, serverName: String, days: Int): CaService {
            require(!exists(dir)) { "${dir.absolutePath} already holds a CA" }
            val tlsCert = generateTlsCertificate(dir, serverName, days)
            val store = KeyStore.open(File(dir, KEYS_FILE).path, wrappingKey)
            val root = createCaRoot(store, name, validityForDays(days.toUInt()))
            File(dir, CA_ROOT_FILE).writeBytes(root.der)
            val state = CaState(root.keyId.toHexString(), serverName, tlsCert.toHexString())
            state.save(dir)
            return CaService(dir, store, state)
        }

        fun open(dir: File, wrappingKey: ByteArray): CaService =
            CaService(dir, KeyStore.open(File(dir, KEYS_FILE).path, wrappingKey), loadCaState(dir))

        fun exists(dir: File) = File(dir, CA_FILE).exists()
    }

    private val rootDer = File(dir, CA_ROOT_FILE).readBytes()
    private val keyId get() = state.keyId.hexToByteArray()

    fun info() = certificateInfo(rootDer)

    /** Checks the pinned TLS handshake with the server at `host:port`, then keeps it. */
    fun connect(host: String, port: Int) {
        val server = Server(host, port, state.tlsCert)
        Http(server).use { it.check() }
        setServer(server)
    }

    fun setServer(server: Server?) {
        state.server = server
        state.save(dir)
        http?.close()
        http = null
    }

    /** `ca_root.der`, `tls-cert.pem` and `tls-key.pem`, for the server's `env/`. */
    fun exportServerFiles(to: File) = copyFiles(SERVER_FILES, dir, to)

    /** A copy of the CA folder as it is now, opened elsewhere with the same wrapping key. */
    fun backup(to: File) = copyFiles(BACKUP_FILES, dir, to)

    /**
     * 5.3.2, both sides in this process: keys into a new store at `userDir` under `userKey`, request
     * and key binding verified, the pair issued, the proof of possession run, `profile.json`
     * written. A failed proof leaves no certificate anywhere.
     */
    fun enroll(userDir: File, userKey: ByteArray, displayName: String, days: Int): IssuedUser {
        val server = state.server ?: error("no server configured")
        val userStore = KeyStore.open(File(userDir, KEYS_FILE).path, userKey)
        val keys = generateUserKeys(userStore)
        val validity = validityForDays(days.toUInt())
        val pair = try {
            val csr = certificateRequest(userStore, keys, displayName)
            val binding = encKeyBinding(userStore, keys, nowSeconds())
            val pair = issuePair(store, rootDer, keyId, csr, binding, validity)
            val pop = popStart(store, pair.certEnc)
            val answer = popAnswer(userStore, keys, pop.envelope)
            check(popCheck(pop.challenge, answer)) { "proof of possession failed" }
            pair
        } catch (e: Exception) {
            userStore.delete(keys.sigKey)
            userStore.delete(keys.encKey)
            throw e
        }
        Profile(userIdText(keys.userId), pair.certSig.toHexString(), pair.certEnc.toHexString(), rootDer.toHexString(), server)
            .save(userDir)
        val issued = IssuedUser(
            userId = userIdText(keys.userId),
            displayName = displayName,
            serialSig = certificateInfo(pair.certSig).serial.toHexString(),
            serialEnc = certificateInfo(pair.certEnc).serial.toHexString(),
            notAfter = validity.notAfter.toLong(),
        )
        state.issued.add(issued)
        state.save(dir)
        return issued
    }

    /**
     * 5.4: both certificates of each user go on the list; the next CRL, complete, as DER. The state
     * changes only once the CRL is signed; a user already revoked adds nothing.
     */
    fun revokeUsers(userIds: Collection<String>, reason: RevocationReason): ByteArray {
        val now = nowSeconds()
        val users = userIds.map { id -> state.issued.find { it.userId == id } ?: error("user $id was not issued by this CA") }
        val added = users.filter { !it.revoked }.flatMap { listOf(it.serialSig, it.serialEnc) }.distinct()
            .map { RevokedSerial(it, now.toLong(), reason.name) }
        val revoked = state.revoked + added
        val number = state.crlNumber + 1
        val entries = revoked.map {
            RevokedEntry(it.serial.hexToByteArray(), it.revokedAt.toULong(), RevocationReason.valueOf(it.reason))
        }
        val crl = issueCrl(store, rootDer, keyId, number.toULong(), now, entries)
        state.revoked.addAll(added)
        state.crlNumber = number
        users.forEach { it.revoked = true }
        state.save(dir)
        return crl
    }

    private var http: Http? = null

    private fun http(): Http = http ?: Http(state.server ?: error("no server configured")).also { http = it }

    /** *CA upload certificates* for the identity in `userDir`. */
    fun uploadPair(userDir: File) {
        val profile = loadProfile(userDir)
        val body = encodeUploadCertificates(profile.certSig.hexToByteArray(), profile.certEnc.hexToByteArray())
        val listed = decodeUploadCertificatesResponse(http().postDer("/v1/ca/certificates", body))
        check(userIdText(listed) == profile.userId) { "the server listed another UserID" }
    }

    /** *CA upload CRL*; the users the server removed, as base32 text. */
    fun uploadCrl(crl: ByteArray): List<String> =
        decodeUploadCrlResponse(http().postDer("/v1/ca/crl", crl)).removed.map { userIdText(it) }

    fun close() {
        http?.close()
        store.close()
    }
}
