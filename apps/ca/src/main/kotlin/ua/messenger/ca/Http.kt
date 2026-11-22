package ua.messenger.ca

import java.io.File
import java.io.IOException
import java.net.Socket
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Duration
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLParameters
import javax.net.ssl.X509ExtendedTrustManager
import ua.messenger.protocol.decodeApiError

/** The server answered with an `ApiError` (transport rule 7). */
class ServerException(val status: Int, val reason: String) : Exception("server answered $status $reason")

/**
 * The transport of `docs/server-api.md` for the CA's two uploads: TLS 1.3 only, the server's
 * end-entity certificate pinned by its DER and nothing else checked (transport rule 1), HTTP/1.1,
 * DER bodies. An extended trust manager is used so that JSSE adds no host name check of its own.
 */
class Http(private val server: Server) : AutoCloseable {
    private val pinned = server.pinnedCert.hexToByteArray()

    private val trust = object : X509ExtendedTrustManager() {
        private fun pin(chain: Array<X509Certificate>) {
            if (chain.isEmpty() || !chain[0].encoded.contentEquals(pinned)) {
                throw CertificateException("server certificate is not the pinned one")
            }
        }
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) = pin(chain)
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String, socket: Socket) = pin(chain)
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String, engine: SSLEngine) = pin(chain)
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) = refuse()
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String, socket: Socket) = refuse()
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String, engine: SSLEngine) = refuse()
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        private fun refuse(): Nothing = throw CertificateException("no client certificates")
    }

    private val client: HttpClient = HttpClient.newBuilder()
        .version(HttpClient.Version.HTTP_1_1)
        .connectTimeout(TIMEOUT)
        .sslContext(SSLContext.getInstance("TLSv1.3").apply { init(null, arrayOf(trust), null) })
        .sslParameters(SSLParameters().apply { protocols = arrayOf("TLSv1.3") })
        .followRedirects(HttpClient.Redirect.NEVER)
        .build()

    private fun uri(path: String) = URI("https://${server.host}:${server.port}$path")

    /** Fails unless the pinned TLS handshake succeeds; any HTTP answer will do. */
    fun check() {
        client.send(HttpRequest.newBuilder(uri("/")).timeout(TIMEOUT).build(), HttpResponse.BodyHandlers.discarding())
    }

    /** `POST path` with a DER body; the DER response body, or [ServerException]. */
    fun postDer(path: String, body: ByteArray): ByteArray {
        val request = HttpRequest.newBuilder(uri(path))
            .timeout(TIMEOUT)
            .header("Content-Type", "application/x-der")
            .POST(HttpRequest.BodyPublishers.ofByteArray(body))
            .build()
        val response = client.send(request, HttpResponse.BodyHandlers.ofInputStream())
        // every answer to the CA is a DER body of at most 64 KiB (transport rule 9)
        val body = response.body().use { it.readNBytes(MAX_BODY + 1) }
        if (body.size > MAX_BODY) throw IOException("the server's answer exceeds $MAX_BODY bytes")
        if (response.statusCode() == 200) return body
        val error = runCatching { decodeApiError(body) }.getOrNull()
        throw ServerException(response.statusCode(), error?.reason ?: "no ApiError body")
    }

    override fun close() = client.close()

    private companion object {
        val TIMEOUT: Duration = Duration.ofSeconds(30)
        const val MAX_BODY = 64 shl 10
    }
}

private val DNS_NAME = Regex("[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?")

/**
 * The server's self-signed ECDSA P-384 certificate for `name` (transport rule 1) and its key, as
 * PEM in `dir`, made by the system `openssl`; returns the certificate's DER, which clients pin. The
 * key file is made owner-only before `openssl` writes into it.
 */
fun generateTlsCertificate(dir: File, name: String, days: Int): ByteArray {
    require(DNS_NAME.matches(name)) { "the server name must be a DNS name" }
    dir.mkdirs()
    val cert = File(dir, TLS_CERT_FILE)
    val key = File(dir, TLS_KEY_FILE)
    key.writeBytes(ByteArray(0))
    ownerOnly(key)
    val process = ProcessBuilder(
        "/usr/bin/openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1",
        // LibreSSL writes explicit curve parameters otherwise, which TLS stacks refuse
        "-pkeyopt", "ec_param_enc:named_curve", "-sha384", "-nodes", "-days", days.toString(), "-subj", "/CN=$name",
        "-addext", "subjectAltName=DNS:$name", "-keyout", key.path, "-out", cert.path,
    ).redirectErrorStream(true).start()
    val output = process.inputStream.bufferedReader().readText()
    check(process.waitFor() == 0) { "openssl failed: ${output.trim()}" }
    return cert.inputStream().use { CertificateFactory.getInstance("X.509").generateCertificate(it).encoded }
}
