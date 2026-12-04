package ua.messenger.android

import android.net.ssl.SSLSockets
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedTrustManager
import ua.messenger.protocol.decodeApiError

/** The server answered with an `ApiError` (transport rule 7). */
class ServerException(val status: Int, val reason: String) : Exception("server answered $status $reason")

/** At most `max` bytes of the stream; more are not read. */
fun InputStream.readAtMost(max: Int): ByteArray {
    val out = ByteArrayOutputStream()
    val buffer = ByteArray(64 shl 10)
    while (out.size() < max) {
        val n = read(buffer, 0, minOf(buffer.size, max - out.size()))
        if (n < 0) break
        out.write(buffer, 0, n)
    }
    return out.toByteArray()
}

/**
 * The transport of `docs/server-api.md` for the user on Android: TLS 1.3 only, the server's
 * end-entity certificate pinned by its DER and nothing else checked (transport rule 1), HTTP/1.1
 * with DER and blob bodies, the session token in `Authorization`. Every request runs on a socket of
 * its own, so authentication can read the exporter value of its connection (RFC 9266), which
 * Android gives from API 29.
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

    /** A TLS 1.3 connection to the server, handshake done; reads stall out after `timeoutMs`. */
    private fun connect(timeoutMs: Int): SSLSocket {
        val socket = tls.socketFactory.createSocket() as SSLSocket
        try {
            socket.enabledProtocols = arrayOf("TLSv1.3")
            socket.soTimeout = timeoutMs
            socket.connect(InetSocketAddress(server.host, server.port), TIMEOUT_MS)
            socket.startHandshake()
            return socket
        } catch (e: Exception) {
            socket.close()
            throw e
        }
    }

    /** `POST path` with a DER body; the response body, at most `max` bytes (transport rule 9). */
    fun post(path: String, body: ByteArray, authorization: String? = null, max: Int = MAX_DER): ByteArray =
        send("POST", path, "application/x-der", body, authorization, max)

    /** `PUT path` with a blob body, which may take a while on a slow link. */
    fun put(path: String, body: ByteArray, authorization: String): ByteArray =
        send("PUT", path, "application/octet-stream", body, authorization, MAX_DER)

    private fun send(method: String, path: String, type: String, body: ByteArray, authorization: String?, max: Int): ByteArray {
        val timeout = if (max > MAX_DER || body.size > MAX_DER) BLOB_TIMEOUT_MS else TIMEOUT_MS
        connect(timeout).use { socket ->
            val input = BufferedInputStream(socket.inputStream)
            return exchange(socket, input, method, path, type, body, authorization, max, last = true)
        }
    }

    /**
     * 5.5 on one TLS connection: *Get challenge* with `challengeBody`, then *Submit auth response*
     * with what `respond` makes of the challenge and the RFC 9266 exporter value of the connection;
     * the auth response's body.
     */
    fun authenticate(challengeBody: ByteArray, respond: (challenge: ByteArray, channelBinding: ByteArray) -> ByteArray): ByteArray {
        connect(TIMEOUT_MS).use { socket ->
            val cb = SSLSockets.exportKeyingMaterial(socket, EXPORTER_LABEL, ByteArray(0), 32)
                ?: throw IOException("the TLS connection gives no exporter value")
            val input = BufferedInputStream(socket.inputStream)
            val challenge = exchange(socket, input, "POST", "/v1/auth/challenge", DER, challengeBody, null, MAX_DER, last = false)
            return exchange(socket, input, "POST", "/v1/auth/response", DER, respond(challenge, cb), null, MAX_DER, last = true)
        }
    }

    /** One HTTP/1.1 request on `socket`; the connection stays open for the next one unless `last`. */
    private fun exchange(
        socket: SSLSocket,
        input: BufferedInputStream,
        method: String,
        path: String,
        type: String,
        body: ByteArray,
        authorization: String?,
        max: Int,
        last: Boolean,
    ): ByteArray {
        val head = buildString {
            append("$method $path HTTP/1.1\r\nHost: ${server.host}:${server.port}\r\n")
            append("Content-Type: $type\r\nContent-Length: ${body.size}\r\n")
            authorization?.let { append("Authorization: $it\r\n") }
            if (last) append("Connection: close\r\n")
            append("\r\n")
        }
        socket.outputStream.apply { write(head.toByteArray()); write(body); flush() }

        val status = line(input).split(' ').getOrNull(1)?.toIntOrNull() ?: throw IOException("not an HTTP answer")
        var length: Int? = null
        for (count in 0..MAX_HEADERS) {
            if (count == MAX_HEADERS) throw IOException("too many headers in the server's answer")
            val header = line(input)
            if (header.isEmpty()) break
            val name = header.substringBefore(':').trim().lowercase()
            val value = header.substringAfter(':', "").trim()
            when (name) {
                "content-length" -> length = value.toIntOrNull()?.takeIf { it >= 0 }
                    ?: throw IOException("bad Content-Length in the server's answer")
                "transfer-encoding" -> throw IOException("the server's answer is not plain: Transfer-Encoding $value")
            }
        }
        val size = length ?: throw IOException("the server's answer has no Content-Length")
        if (size > max) throw IOException("the server's answer exceeds $max bytes")
        val answer = input.readAtMost(size)
        if (answer.size != size) throw IOException("the server's answer was cut short")

        if (status == 200) return answer
        val error = runCatching { decodeApiError(answer) }.getOrNull()
        throw ServerException(status, error?.reason ?: "no ApiError body")
    }

    private fun line(input: BufferedInputStream): String {
        val out = ByteArrayOutputStream()
        while (true) {
            val b = input.read()
            if (b < 0) throw IOException("the server closed the connection")
            if (b == '\n'.code) return out.toString("US-ASCII").trimEnd('\r')
            if (out.size() >= MAX_LINE) throw IOException("header line too long in the server's answer")
            out.write(b)
        }
    }

    override fun close() {}

    private companion object {
        const val DER = "application/x-der"
        const val TIMEOUT_MS = 30_000
        const val BLOB_TIMEOUT_MS = 600_000
        const val EXPORTER_LABEL = "EXPORTER-Channel-Binding"
        const val MAX_DER = 64 shl 10
        const val MAX_LINE = 8 shl 10
        const val MAX_HEADERS = 100
    }
}
