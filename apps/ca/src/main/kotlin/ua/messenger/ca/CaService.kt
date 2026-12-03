package ua.messenger.ca

import java.io.File
import ua.messenger.protocol.KeyStore
import ua.messenger.protocol.RevocationReason
import ua.messenger.protocol.RevokedEntry
import ua.messenger.protocol.certificateInfo
import ua.messenger.protocol.createCaRoot
import ua.messenger.protocol.decodeUploadCrlResponse
import ua.messenger.protocol.FfiException
import ua.messenger.protocol.issueCrl
import ua.messenger.protocol.nowSeconds
import ua.messenger.protocol.userIdText
import ua.messenger.protocol.validityForDays

/**
 * The CA role of 5.4 in local mode over the protocol bricks: `CA_root` and its key in the CA folder
 * with the server's TLS certificate, and CRLs complete with every revocation so far. The enrolment
 * of 5.3 (invitations, review, issuance) comes with the apps stage of the redesign.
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

    fun info() = certificateInfo(rootDer)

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

    /** `ca_root.der`, `tls-cert.pem` and `tls-key.pem`, for the server's `env/`. */
    fun exportServerFiles(to: File) = copyFiles(SERVER_FILES, dir, to)

    /** A copy of the CA folder as it is now, opened elsewhere with the same passphrase. */
    fun backup(to: File) = copyFiles(BACKUP_FILES + listOfNotNull(CRL_FILE.takeIf { File(dir, it).exists() }), dir, to)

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

    private var http: Http? = null

    private fun http(): Http = http ?: Http(state.server ?: error("no server configured")).also { http = it }

    /** The last CRL signed, if any. */
    fun storedCrl(): ByteArray? = File(dir, CRL_FILE).takeIf { it.exists() }?.readBytes()

    /** *CA upload CRL*; the users the server removed, as base32 text. */
    fun uploadCrl(crl: ByteArray): List<String> {
        val result = decodeUploadCrlResponse(caUpload { http().postDer("/v1/crl", crl) })
        state.crlUploaded = maxOf(state.crlUploaded, result.crlNumber.toLong())
        state.save(dir)
        return result.removed.map { userIdText(it) }
    }

    /** A CA upload; `400 invalid` mostly means the server runs with another CA's `CA_root`. */
    private fun caUpload(call: () -> ByteArray): ByteArray = try {
        call()
    } catch (e: ServerException) {
        if (e.status != 400 || e.reason != "Invalid") throw e
        throw IllegalStateException(
            "the server refused it as invalid: it probably runs with another CA's CA_root; export the server " +
                "files from this CA and restart the server",
            e,
        )
    }

    fun close() {
        http?.close()
        store.close()
    }
}
