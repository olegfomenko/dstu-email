package ua.messenger.user

import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import ua.messenger.protocol.Contact as Pair
import ua.messenger.protocol.FfiException
import ua.messenger.protocol.FileData
import ua.messenger.protocol.KeyStore
import ua.messenger.protocol.EnrolmentRecord
import ua.messenger.protocol.answerChallenge
import ua.messenger.protocol.challengeRequest
import ua.messenger.protocol.composeMessage
import ua.messenger.protocol.createCaRoot
import ua.messenger.protocol.createInvite
import ua.messenger.protocol.generateUserKeys
import ua.messenger.protocol.finishEnrolment
import ua.messenger.protocol.nowSeconds
import ua.messenger.protocol.openAttachment
import ua.messenger.protocol.openMessage
import ua.messenger.protocol.requestCertificates
import ua.messenger.protocol.randomWrappingKey
import ua.messenger.protocol.userIdText
import ua.messenger.protocol.validityForDays

/** A CA in a temporary store that enrols users into identity folders by 5.3, both sides here. */
class TestCa(dir: File) {
    private val store = KeyStore.open(File(dir, KEYS_FILE).path, randomWrappingKey())
    private val root = createCaRoot(store, "Test CA", validityForDays(30u))
    val rootDer: ByteArray get() = root.der

    /** An identity for `name` in the new folder `dir` under `passphrase`; its wrapping key. */
    fun issue(name: String, server: Server, dir: File, passphrase: String): ByteArray {
        newFolder(dir)
        val key = newKdf(dir, passphrase)
        KeyStore.open(File(dir, KEYS_FILE).path, key).use { s ->
            val keys = generateUserKeys(s)
            val now = nowSeconds()
            // certificates for 7 days, within the test CA's 30
            val invite = createInvite(store, root.der, root.keyId, name, 7u, now + 3600u, now)
            fun record(vararg m: ByteArray) = EnrolmentRecord(invite.enrolmentId, invite.invite, m.toList())
            val first = requestCertificates(s, keys, root.der, invite.code, invite.invite, now)
            val challenge = challengeRequest(store, root.der, root.keyId, invite.code, record(first.message), now)
            val second = answerChallenge(s, root.der, keys, record(first.message, challenge.response), first, now)
            val pair = finishEnrolment(
                store, root.der, root.keyId, invite.code, challenge.y,
                record(first.message, challenge.response, second.message), now,
            ).pair!!
            checkedProfile(
                Profile(
                    userIdText(keys.userId), pair.certSig.toHexString(), pair.certEnc.toHexString(),
                    root.der.toHexString(), server, "mail.test",
                ),
            ).save(dir)
        }
        return key
    }
}

private const val ALICE = "alice's passphrase"
private const val BOB = "bob's"

/** Identity folders and the user bricks over the built library: compose, open, attachments. */
class UserServiceTest {
    private fun tempDir(name: String): File {
        val dir = File(System.getProperty("java.io.tmpdir"), "user-test-${ProcessHandle.current().pid()}-$name")
        dir.deleteRecursively()
        dir.mkdirs()
        return dir
    }

    @Test
    fun opensComposesAndOpens() {
        val root = tempDir("user")
        val ca = TestCa(File(root, "ca"))
        val server = Server("127.0.0.1", 8443, "00")
        val aliceDir = File(root, "alice")
        val bobDir = File(root, "bob")
        val aliceKey = ca.issue("Alice", server, aliceDir, ALICE)
        val bobKey = ca.issue("Bob", server, bobDir, BOB)
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(aliceDir.toPath())))
        assertFalse(isNewIdentityFolder(aliceDir))
        assertFalse(isPending(aliceDir))

        // a profile whose UserID is not its certificates' is refused
        val p = loadProfile(aliceDir)
        val refused = assertFailsWith<IllegalArgumentException> { checkedProfile(p.copy(userId = "../../escaped")) }
        assertTrue(refused.message!!.contains("UserID"), "refused by the UserID check: ${refused.message}")

        // an identity opens with its passphrase, and only with it
        val alice = UserService.open(aliceDir, ALICE)
        assertEquals("Alice", alice.displayName)
        assertEquals(server, alice.profile.server)
        alice.close()
        assertFailsWith<IllegalArgumentException> { UserService.open(aliceDir, BOB) }
        assertFailsWith<IllegalArgumentException> { UserService.open(File(root, "empty"), ALICE) }
        assertFailsWith<IllegalArgumentException> { UserService.open(File("relative"), ALICE) }

        val a = loadProfile(aliceDir)
        val b = loadProfile(bobDir)
        val bobPair = Pair(
            ua.messenger.protocol.userIdFromText(b.userId), "Bob",
            b.certSig.hexToByteArray(), b.certEnc.hexToByteArray(),
        )
        val file = FileData("note.txt", "text/plain", "hello file".toByteArray())
        val out = KeyStore.open(File(aliceDir, KEYS_FILE).path, aliceKey).use { s ->
            composeMessage(
                s, a.certSig.hexToByteArray(), a.certEnc.hexToByteArray(), ca.rootDer, nowSeconds(),
                listOf(bobPair), "Hi", "Hello, Bob", listOf(file),
            )
        }
        assertEquals(1, out.blobs.size)

        KeyStore.open(File(bobDir, KEYS_FILE).path, bobKey).use { s ->
            val m = openMessage(s, b.certEnc.hexToByteArray(), ca.rootDer, nowSeconds(), out.envelope)
            assertEquals(a.userId, userIdText(m.sender))
            assertEquals("Alice", m.senderName)
            assertContentEquals(a.certSig.hexToByteArray(), m.senderCertSig)
            assertEquals("Hello, Bob", m.body)
            val att = m.attachments.single()
            assertContentEquals(out.blobs.single().blobId, att.blobId)
            assertContentEquals(file.data, openAttachment(att, out.blobs.single().data))
            assertFailsWith<FfiException> { openAttachment(att, out.blobs.single().data + 1) }
            assertFailsWith<FfiException> { openMessage(s, b.certEnc.hexToByteArray(), ca.rootDer, nowSeconds() + 2u * 86400u, out.envelope) }
        }
        // the sender is a recipient too, so the Sent folder can open its own messages
        KeyStore.open(File(aliceDir, KEYS_FILE).path, aliceKey).use { s ->
            val m = openMessage(s, a.certEnc.hexToByteArray(), ca.rootDer, nowSeconds(), out.envelope)
            assertFalse(m.to.any { userIdText(it) == a.userId })
        }
    }

    /** R7 and the read flag: expired messages go with their attachments, a read one stays read. */
    @Test
    fun deletesExpiredAndKeepsReadState() {
        val root = tempDir("expiry")
        TestCa(File(root, "ca")).issue("Alice", Server("127.0.0.1", 8443, "00"), File(root, "alice"), ALICE)
        val alice = UserService.open(File(root, "alice"), ALICE)
        val dir = File(root, "alice/messages").apply { mkdirs() }
        val now = nowSeconds().toLong()
        fun put(id: String, date: Long) {
            File(dir, id).mkdirs()
            File(dir, "$id/0-a.txt").writeText("a")
            StoredMessage(id, "x", "X", listOf(alice.profile.userId), date, "s", "b", emptyList()).save(File(dir, "$id.json"))
        }
        put("old", now - TTL_SECONDS)
        put("new", now - TTL_SECONDS + 60)
        assertEquals(1, alice.deleteExpired())
        assertFalse(File(dir, "old.json").exists() || File(dir, "old").exists())
        val fresh = alice.messages().single()
        assertFalse(fresh.read)
        alice.markRead(fresh)
        assertTrue(alice.messages().single().read)
        // a message deleted meanwhile is not written back by marking it read
        File(dir, "new.json").delete()
        alice.markRead(fresh)
        assertTrue(alice.messages().isEmpty())
        alice.close()
    }
}
