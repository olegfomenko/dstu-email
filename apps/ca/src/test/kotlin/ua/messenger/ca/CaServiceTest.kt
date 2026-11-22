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
import ua.messenger.protocol.validateUserCertificate

/** The CA logic over the protocol bricks and the built library: create, enrol, revoke, back up. */
private const val PASSPHRASE = "a passphrase for the test"
private const val CA_PASSPHRASE = "the CA's own passphrase"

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
        val ca = CaService.create(File(root, "ca"), CA_PASSPHRASE, "Test CA", "mail.test", 3650)
        assertTrue(File(root, "ca/$KDF_FILE").exists())
        assertTrue(ca.info().subject.contains("Test CA"))
        assertFailsWith<IllegalStateException> { ca.enroll(File(root, "bob.uaid"), PASSPHRASE, "Bob", 365) }
        val server = Server("127.0.0.1", 8443, ca.state.tlsCert)
        ca.setServer(server)

        ca.exportServerFiles(File(root, "env"))
        assertEquals(SERVER_FILES.toSet(), File(root, "env").list()?.toSet())
        val tlsKey = File(root, "env/$TLS_KEY_FILE").toPath()
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(tlsKey)))
        assertTrue(File(root, "env/$TLS_CERT_FILE").readText().startsWith("-----BEGIN CERTIFICATE-----"))
        assertTrue(File(root, "env/$CA_ROOT_FILE").readBytes().contentEquals(File(root, "ca/$CA_ROOT_FILE").readBytes()))

        val aliceFile = File(root, "alice.uaid")
        val alice = ca.enroll(aliceFile, PASSPHRASE, "Alice", 365)
        assertEquals("Alice", alice.displayName)
        val profile = readIdentityProfile(aliceFile)
        val entries = java.util.zip.ZipFile(aliceFile).use { z -> z.entries().toList().map { it.name }.toSet() }
        assertEquals(setOf(KEYS_FILE, PROFILE_FILE, PROFILE_TAG_FILE, KDF_FILE), entries)
        assertEquals("mail.test", profile.serverId)
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(aliceFile.toPath())))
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
        assertTrue(ca.storedCrl()!!.contentEquals(crl), "the CRL is kept until it is uploaded")
        assertEquals(0L, ca.state.crlUploaded)
        // a revoked user is not listed again, and no identity file is overwritten
        assertFailsWith<IllegalStateException> { ca.uploadPair(aliceFile) }
        assertFailsWith<IllegalArgumentException> { ca.enroll(aliceFile, PASSPHRASE, "Carol", 365) }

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
}
