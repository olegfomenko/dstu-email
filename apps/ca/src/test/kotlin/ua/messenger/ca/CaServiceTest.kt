package ua.messenger.ca

import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import ua.messenger.protocol.RevocationReason
import ua.messenger.protocol.nowSeconds

private const val PASSPHRASE = "a passphrase for the test"
private const val CA_PASSPHRASE = "the CA's own passphrase"

/** The CA logic over the protocol bricks and the built library: create, revoke, back up. */
class CaServiceTest {
    private fun tempDir(name: String): File {
        val dir = File(System.getProperty("java.io.tmpdir"), "ca-test-${ProcessHandle.current().pid()}-$name")
        dir.deleteRecursively()
        dir.mkdirs()
        return dir
    }

    @Test
    fun createsRevokesAndReopens() {
        val root = tempDir("ca")
        val ca = CaService.create(File(root, "ca"), CA_PASSPHRASE, "Test CA", "mail.test", 3650)
        assertTrue(File(root, "ca/$KDF_FILE").exists())
        assertTrue(ca.info().subject.contains("Test CA"))
        val server = Server("127.0.0.1", 8443, ca.state.tlsCert)
        ca.setServer(server)

        ca.exportServerFiles(File(root, "env"))
        assertEquals(SERVER_FILES.toSet(), File(root, "env").list()?.toSet())
        val tlsKey = File(root, "env/$TLS_KEY_FILE").toPath()
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(tlsKey)))
        assertTrue(File(root, "env/$TLS_CERT_FILE").readText().startsWith("-----BEGIN CERTIFICATE-----"))
        assertTrue(File(root, "env/$CA_ROOT_FILE").readBytes().contentEquals(File(root, "ca/$CA_ROOT_FILE").readBytes()))

        // a user in the register, as issuance (5.3.7) records one; its serials go on the CRL
        val alice = IssuedUser(
            userId = "a".repeat(52), displayName = "Alice", serialSig = "01", serialEnc = "02",
            notAfter = nowSeconds().toLong() + 86_400,
        )
        ca.state.issued.add(alice)

        val crl = ca.revokeUsers(listOf(alice.userId), RevocationReason.KEY_COMPROMISE)
        assertTrue(crl.size > 100)
        assertTrue(ca.state.issued.single().revoked)
        assertEquals(1L, ca.state.crlNumber)
        assertTrue(ca.storedCrl()!!.contentEquals(crl), "the CRL is kept until it is uploaded")
        assertEquals(0L, ca.state.crlUploaded)
        ca.state.save(File(root, "ca"))

        ca.backup(File(root, "backup"))
        assertFailsWith<IllegalArgumentException> { ca.backup(File(root, "backup")) }
        assertFailsWith<IllegalArgumentException> { ca.exportServerFiles(File(root, "env")) }
        ca.close()
        // a backup opens with the CA's passphrase, and only with it
        assertFailsWith<IllegalArgumentException> { CaService.open(File(root, "backup"), PASSPHRASE) }
        val again = CaService.open(File(root, "backup"), CA_PASSPHRASE)
        assertEquals(1, again.state.issued.size)
        assertEquals(2, again.state.revoked.size, "both certificates of the user")
        val second = again.revokeUsers(listOf(alice.userId), RevocationReason.UNSPECIFIED)
        assertTrue(second.size > 100)
        assertEquals(2L, again.state.crlNumber)
        assertEquals(2, again.state.revoked.size, "revoking a revoked user adds nothing")
        assertFailsWith<IllegalStateException> { again.revokeUsers(listOf("nobody"), RevocationReason.UNSPECIFIED) }
        again.close()

        assertFailsWith<IllegalArgumentException> { CaService.open(File(root, "nothing"), CA_PASSPHRASE) }
        File(root, "backup/$KEYS_FILE").delete()
        assertFailsWith<IllegalArgumentException> { CaService.open(File(root, "backup"), CA_PASSPHRASE) }
        assertFailsWith<IllegalArgumentException> { CaService.create(File(root, "ca"), CA_PASSPHRASE, "Again", "mail.test", 365) }
        assertFailsWith<IllegalArgumentException> { CaService.create(File(root, "bad"), CA_PASSPHRASE, "Bad", "/CN=x", 365) }
        assertTrue(CaService.isNew(File(root, "bad")), "a failed create leaves no CA files")
    }

    @Test
    fun usersExportAsQuotedCsvWithFormulasDefused() {
        // 2100-01-01 12:00 UTC; dates are written in UTC
        val user = IssuedUser("abc", "=HYPERLINK(\"x\")", "01", "02", 4_102_488_000)
        assertEquals(
            "\"Name\",\"UserID\",\"Valid until\",\"Status\"\r\n" +
                "\"'=HYPERLINK(\"\"x\"\")\",\"abc\",\"2100-01-01\",\"Issued\"\r\n",
            csv(listOf(user)),
        )
    }
}
