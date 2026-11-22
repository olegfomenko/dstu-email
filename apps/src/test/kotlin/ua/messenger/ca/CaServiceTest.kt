package ua.messenger.ca

import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import ua.messenger.protocol.FfiException
import ua.messenger.protocol.Kind
import ua.messenger.protocol.RevocationReason
import ua.messenger.protocol.certificateInfo
import ua.messenger.protocol.nowSeconds
import ua.messenger.protocol.randomWrappingKey
import ua.messenger.protocol.validateUserCertificate

/** The CA logic over the protocol bricks and the built library: create, enrol, revoke, back up. */
class CaServiceTest {
    private fun tempDir(name: String): File {
        val dir = File(System.getProperty("java.io.tmpdir"), "ca-test-${ProcessHandle.current().pid()}-$name")
        dir.deleteRecursively()
        dir.mkdirs()
        return dir
    }

    @Test
    fun enrolsRevokesAndReopens() {
        val root = tempDir("ca")
        val caKey = randomWrappingKey()
        val ca = CaService.create(File(root, "ca"), caKey, "Test CA", "mail.test", 3650)
        assertTrue(ca.info().subject.contains("Test CA"))
        assertFailsWith<IllegalStateException> { ca.enroll(File(root, "bob"), randomWrappingKey(), "Bob", 365) }
        val server = Server("127.0.0.1", 8443, ca.state.tlsCert)
        ca.setServer(server)

        ca.exportServerFiles(File(root, "env"))
        assertEquals(SERVER_FILES.toSet(), File(root, "env").list()?.toSet())
        val tlsKey = File(root, "env/$TLS_KEY_FILE").toPath()
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(tlsKey)))
        assertTrue(File(root, "env/$TLS_CERT_FILE").readText().startsWith("-----BEGIN CERTIFICATE-----"))
        assertTrue(File(root, "env/$CA_ROOT_FILE").readBytes().contentEquals(File(root, "ca/$CA_ROOT_FILE").readBytes()))

        val userKey = randomWrappingKey()
        val alice = ca.enroll(File(root, "alice"), userKey, "Alice", 365)
        assertEquals("Alice", alice.displayName)
        val profile = loadProfile(File(root, "alice"))
        assertEquals(alice.userId, profile.userId)
        assertEquals(server, profile.server)
        val now = nowSeconds()
        validateUserCertificate(profile.certSig.hexToByteArray(), Kind.USER_SIG, profile.caRoot.hexToByteArray(), now)
        assertEquals(profile.caRoot, File(root, "ca/$CA_ROOT_FILE").readBytes().toHexString())
        validateUserCertificate(profile.certEnc.hexToByteArray(), Kind.USER_ENC, profile.caRoot.hexToByteArray(), now)
        assertEquals(alice.userId, certificateInfo(profile.certSig.hexToByteArray()).userId?.let { ua.messenger.protocol.userIdText(it) })

        val crl = ca.revokeUsers(listOf(alice.userId), RevocationReason.KEY_COMPROMISE)
        assertTrue(crl.size > 100)
        assertTrue(ca.state.issued.single().revoked)
        assertEquals(1L, ca.state.crlNumber)

        ca.backup(File(root, "backup"))
        ca.close()
        val again = CaService.open(File(root, "backup"), caKey)
        assertEquals(1, again.state.issued.size)
        assertEquals(2, again.state.revoked.size, "both certificates of the user")
        val second = again.revokeUsers(listOf(alice.userId), RevocationReason.UNSPECIFIED)
        assertTrue(second.size > 100)
        assertEquals(2L, again.state.crlNumber)
        assertEquals(2, again.state.revoked.size, "revoking a revoked user adds nothing")
        assertFailsWith<IllegalStateException> { again.revokeUsers(listOf("nobody"), RevocationReason.UNSPECIFIED) }
        again.close()

        assertFailsWith<FfiException> { CaService.open(File(root, "ca"), userKey) }
        assertFailsWith<FfiException.Argument> { CaService.open(File(root, "ca"), byteArrayOf(1)) }
        assertFailsWith<IllegalArgumentException> { CaService.create(File(root, "ca"), caKey, "Again", "mail.test", 365) }
        assertFailsWith<IllegalArgumentException> { CaService.create(File(root, "bad"), caKey, "Bad", "/CN=x", 365) }
    }
}
