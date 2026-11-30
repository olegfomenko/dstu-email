package ua.messenger.ca

import java.io.File
import java.nio.file.Files
import ua.messenger.protocol.CertPair
import ua.messenger.protocol.KeyStore
import ua.messenger.protocol.RevocationReason
import ua.messenger.protocol.RevokedEntry
import ua.messenger.protocol.certificateInfo
import ua.messenger.protocol.certificateRequest
import ua.messenger.protocol.createCaRoot
import ua.messenger.protocol.decodeUploadCertificatesResponse
import ua.messenger.protocol.decodeUploadCrlResponse
import ua.messenger.protocol.FfiException
import ua.messenger.protocol.encKeyBinding
import ua.messenger.protocol.encodeUploadCertificates
import ua.messenger.protocol.generateUserKeys
import ua.messenger.protocol.issueCrl
import ua.messenger.protocol.issuePair
import ua.messenger.protocol.nowSeconds
import ua.messenger.protocol.popAnswer
import ua.messenger.protocol.popCheck
import ua.messenger.protocol.popStart
import ua.messenger.protocol.tokenInit
import ua.messenger.protocol.tokens
import ua.messenger.protocol.UserKeysInfo
import ua.messenger.protocol.Validity
import ua.messenger.protocol.userIdText
import ua.messenger.protocol.validityForDays

/** The token's PKCS #11 library: beside libprotocol in a packaged app, else the vendored one. */
val SISP11: String = System.getProperty("compose.application.resources.dir")?.let { File(it, "libsisp11.dylib").path }
    ?: System.getProperty("sisp11.path") ?: "libsisp11.dylib"

/**
 * Held around every use of [SISP11]: each call loads and finalizes the library, and two at once
 * (the token check polling while an enrolment starts) would finalize it under the other.
 */
val TOKEN_LOCK = Any()

/**
 * The CA role of 5.3 and 5.4 in local mode over the protocol bricks: `CA_root` and its key in the
 * CA folder with the server's TLS certificate, enrolment that drives both the CA's and the new
 * user's key store in one process, CRLs complete with every revocation so far, and the two uploads
 * of transport rule 6.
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
     * 5.3.2, both sides in this process: keys into a new store under a wrapping key derived from
     * `passphrase`, request and key binding verified, the pair issued, the proof of possession run;
     * then the identity file written to `out`. The CA keeps no copy of the user's keys.
     */
    fun enroll(out: File, passphrase: String, displayName: String, days: Int): IssuedUser {
        val server = state.server ?: error("connect to the server first")
        // the CA keeps no copy of a user's keys, so an identity file is never overwritten
        require(!out.exists()) { "${out.absolutePath} exists; choose another name" }
        val kdf = Kdf.new()
        val userKey = kdf.key(passphrase)
        val validity = validityForDays(days.toUInt())
        val work = Files.createTempDirectory("enrol").toFile()
        try {
            val (keys, pair) = KeyStore.open(File(work, KEYS_FILE).path, userKey).use { userStore ->
                val keys = generateUserKeys(userStore)
                val csr = certificateRequest(userStore, keys, displayName)
                val binding = encKeyBinding(userStore, keys, nowSeconds())
                val pair = issuePair(store, rootDer, keyId, csr, binding, validity)
                val pop = popStart(store, pair.certEnc)
                val answer = popAnswer(userStore, keys, pop.envelope)
                check(popCheck(pop.challenge, answer)) { "proof of possession failed" }
                keys to pair
            }
            return handOver(work, out, keys, pair, validity, displayName, server, userKey, kdf, token = null)
        } finally {
            work.deleteRecursively()
        }
    }

    /**
     * 5.3.2 onto the one token plugged in: its PINs set, which wipes it, keys generated and request
     * and key binding signed on it, the pair issued, the proof of possession run with it, both
     * certificates stored on it; then the handover file (the profile, no keys) written to `out`.
     * `step` hears each of these six steps as it starts.
     */
    fun enrollToken(
        out: File,
        soPin: String,
        newSoPin: String,
        pin: String,
        displayName: String,
        days: Int,
        step: (Int) -> Unit,
    ): IssuedUser = synchronized(TOKEN_LOCK) {
        val server = state.server ?: error("connect to the server first")
        require(!out.exists()) { "${out.absolutePath} exists; choose another name" }
        val serial = tokens(SISP11).singleOrNull()?.serial ?: error("plug in exactly one token")
        val validity = validityForDays(days.toUInt())
        step(0)
        tokenInit(SISP11, soPin, newSoPin, pin)
        val (keys, pair) = KeyStore.token(SISP11, pin).use { token ->
            step(1)
            val keys = generateUserKeys(token)
            step(2)
            val csr = certificateRequest(token, keys, displayName)
            val binding = encKeyBinding(token, keys, nowSeconds())
            step(3)
            val pair = issuePair(store, rootDer, keyId, csr, binding, validity)
            step(4)
            val pop = popStart(store, pair.certEnc)
            check(popCheck(pop.challenge, popAnswer(token, keys, pop.envelope))) { "proof of possession failed" }
            step(5)
            token.storeCertificate(pair.certSig)
            token.storeCertificate(pair.certEnc)
            keys to pair
        }
        val work = Files.createTempDirectory("enrol").toFile()
        try {
            handOver(work, out, keys, pair, validity, displayName, server, null, null, serial)
        } finally {
            work.deleteRecursively()
        }
    }

    /** The profile and identity file of a new pair, written from `work`, and its register entry. */
    private fun handOver(
        work: File,
        out: File,
        keys: UserKeysInfo,
        pair: CertPair,
        validity: Validity,
        displayName: String,
        server: Server,
        wrappingKey: ByteArray?,
        kdf: Kdf?,
        token: String?,
    ): IssuedUser {
        val userId = userIdText(keys.userId)
        Profile(userId, pair.certSig.toHexString(), pair.certEnc.toHexString(), rootDer.toHexString(), server, state.serverName)
            .save(work)
        writeIdentityFile(work, out, wrappingKey, kdf)
        val issued = IssuedUser(
            userId = userId,
            displayName = displayName,
            serialSig = certificateInfo(pair.certSig).serial.toHexString(),
            serialEnc = certificateInfo(pair.certEnc).serial.toHexString(),
            notAfter = validity.notAfter.toLong(),
            token = token,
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

    /** *CA upload certificates* for the pair in the identity file `file`, issued and not revoked. */
    fun uploadPair(file: File) {
        val profile = readIdentityProfile(file)
        val user = state.issued.find { it.userId == profile.userId } ?: error("this CA did not issue ${file.name}")
        check(!user.revoked) { "${user.displayName} is revoked" }
        val body = encodeUploadCertificates(profile.certSig.hexToByteArray(), profile.certEnc.hexToByteArray())
        val listed = decodeUploadCertificatesResponse(caUpload { http().postDer("/v1/ca/certificates", body) })
        check(userIdText(listed) == profile.userId) { "the server listed another UserID" }
    }

    /** The last CRL signed, if any. */
    fun storedCrl(): ByteArray? = File(dir, CRL_FILE).takeIf { it.exists() }?.readBytes()

    /** *CA upload CRL*; the users the server removed, as base32 text. */
    fun uploadCrl(crl: ByteArray): List<String> {
        val result = decodeUploadCrlResponse(caUpload { http().postDer("/v1/ca/crl", crl) })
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
