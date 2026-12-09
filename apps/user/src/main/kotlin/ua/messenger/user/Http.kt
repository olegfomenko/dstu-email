package ua.messenger.user

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import javax.net.ssl.ExtendedSSLSession
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedTrustManager
import ua.messenger.protocol.decodeApiError

/** The server answered with an `ApiError` (transport rule 7). */
class ServerException(val status: Int, val reason: String) : Exception("server answered $status $reason")

/**
 * The transport of `docs/server-api.md` for the user: TLS 1.3 only, the server's end-entity
 * certificate pinned by its DER and nothing else checked (transport rule 1), HTTP/1.1, DER and blob
 * bodies, the session token in `Authorization`. An extended trust manager is used so that JSSE adds
 * no host name check. Authentication runs on a socket of its own: it needs the exporter value of
 * its connection, which `HttpClient` does not expose.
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

    private val tls = SSLContext.getInstance("TLSv1.3").apply { init(null, arrayOf(trust), null) }

    private val client: HttpClient = HttpClient.newBuilder()
        .version(HttpClient.Version.HTTP_1_1)
        .connectTimeout(TIMEOUT)
        .sslContext(tls)
        .sslParameters(SSLParameters().apply { protocols = arrayOf("TLSv1.3") })
        .followRedirects(HttpClient.Redirect.NEVER)
        .build()

    /** `POST path` with a DER body; the response body, at most `max` bytes (transport rule 9). */
    fun post(path: String, body: ByteArray, authorization: String? = null, max: Int = MAX_DER): ByteArray =
        send(path, "POST", "application/x-der", body, authorization, max)

    /** `PUT path` with a blob body, which may take a while on a slow link. */
    fun put(path: String, body: ByteArray, authorization: String): ByteArray =
        send(path, "PUT", "application/octet-stream", body, authorization, MAX_DER, BLOB_TIMEOUT)

    private fun send(
        path: String,
        method: String,
        type: String,
        body: ByteArray,
        authorization: String?,
        max: Int,
        timeout: Duration = if (max > MAX_DER) BLOB_TIMEOUT else TIMEOUT,
    ): ByteArray {
        val request = HttpRequest.newBuilder(URI("https://${server.host}:${server.port}$path"))
            .timeout(timeout)
            .header("Content-Type", type)
            .apply { authorization?.let { header("Authorization", it) } }
            .method(method, HttpRequest.BodyPublishers.ofByteArray(body))
            .build()
        val response = client.send(request, HttpResponse.BodyHandlers.ofInputStream())
        // the request timeout ends once headers arrive; the body read gets a deadline of its own
        val answer = response.body().use { stream ->
            try {
                CompletableFuture.supplyAsync { stream.readNBytes(max + 1) }.get(timeout.toMillis(), TimeUnit.MILLISECONDS)
            } catch (e: TimeoutException) {
                throw IOException("the server's answer stalled", e)
            } catch (e: ExecutionException) {
                throw e.cause as? IOException ?: IOException(e.cause)
            }
        }
        if (answer.size > max) throw IOException("the server's answer exceeds $max bytes")
        return answer(response.statusCode(), answer)
    }

    private fun answer(status: Int, body: ByteArray): ByteArray {
        if (status == 200) return body
        val error = runCatching { decodeApiError(body) }.getOrNull()
        throw ServerException(status, error?.reason ?: "no ApiError body")
    }

    /**
     * 5.5 on one TLS connection: *Get challenge* with `challengeBody`, then *Submit auth response*
     * with what `respond` makes of the challenge and the RFC 9266 exporter value of the connection;
     * the auth response's body.
     */
    fun authenticate(challengeBody: ByteArray, respond: (challenge: ByteArray, channelBinding: ByteArray) -> ByteArray): ByteArray {
        (tls.socketFactory.createSocket() as SSLSocket).use { socket ->
            socket.sslParameters = SSLParameters().apply { protocols = arrayOf("TLSv1.3") }
            socket.soTimeout = TIMEOUT.toMillis().toInt()
            socket.connect(InetSocketAddress(server.host, server.port), TIMEOUT.toMillis().toInt())
            socket.startHandshake()
            val cb = (socket.session as ExtendedSSLSession).exportKeyingMaterialData(EXPORTER_LABEL, ByteArray(0), 32)
            val input = BufferedInputStream(socket.inputStream)
            val challenge = exchange(socket, input, "/v1/auth/challenge", challengeBody)
            return exchange(socket, input, "/v1/auth/response", respond(challenge, cb))
        }
    }

    /** One HTTP/1.1 `POST` with a DER body on `socket`, kept open for the next one. */
    private fun exchange(socket: SSLSocket, input: BufferedInputStream, path: String, body: ByteArray): ByteArray {
        val head = "POST $path HTTP/1.1\r\nHost: ${server.host}:${server.port}\r\n" +
            "Content-Type: application/x-der\r\nContent-Length: ${body.size}\r\n\r\n"
        socket.outputStream.apply { write(head.toByteArray()); write(body); flush() }
        val status = line(input).split(' ').getOrNull(1)?.toIntOrNull() ?: throw IOException("not an HTTP answer")
        var length: Int? = null
        for (count in 0..MAX_HEADERS) {
            if (count == MAX_HEADERS) throw IOException("too many headers in the auth answer")
            val header = line(input)
            if (header.isEmpty()) break
            val name = header.substringBefore(':').trim().lowercase()
            val value = header.substringAfter(':', "").trim()
            when (name) {
                "content-length" -> length = value.toIntOrNull()?.takeIf { it in 0..MAX_DER }
                    ?: throw IOException("bad Content-Length in the auth answer")
                "transfer-encoding" -> throw IOException("the auth answer is not plain: Transfer-Encoding $value")
            }
        }
        val body = input.readNBytes(length ?: throw IOException("the auth answer has no Content-Length"))
        if (body.size != length) throw IOException("the auth answer was cut short")
        return answer(status, body)
    }

    private fun line(input: BufferedInputStream): String {
        val out = ByteArrayOutputStream()
        while (true) {
            val b = input.read()
            if (b < 0) throw IOException("the server closed the auth connection")
            if (b == '\n'.code) return out.toString(Charsets.US_ASCII).trimEnd('\r')
            if (out.size() >= MAX_LINE) throw IOException("header line too long in the auth answer")
            out.write(b)
        }
    }

    override fun close() = client.close()

    companion object {
        internal val TIMEOUT: Duration = Duration.ofSeconds(30)
        private const val EXPORTER_LABEL = "EXPORTER-Channel-Binding"
        private val BLOB_TIMEOUT: Duration = Duration.ofMinutes(10)
        private const val MAX_DER = 64 shl 10
        private const val MAX_LINE = 8 shl 10
        private const val MAX_HEADERS = 100
    }
}
