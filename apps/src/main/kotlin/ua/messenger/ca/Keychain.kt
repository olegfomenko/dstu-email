package ua.messenger.ca

import java.io.File

/**
 * The 32-byte wrapping keys of the CA folders this machine knows, in the macOS keychain through
 * the `security` tool: one generic password per folder, service `ua.messenger.ca`, the folder's
 * absolute path as the account, the key as hex. The key is written through the tool's interactive
 * mode on stdin, so it never appears on a command line.
 */
object Keychain {
    private const val SERVICE = "ua.messenger.ca"

    fun load(dir: File): ByteArray? {
        val out = run(listOf("security", "find-generic-password", "-s", SERVICE, "-a", dir.absolutePath, "-w"))
            ?: return null
        return out.trim().takeIf { it.length == 64 }?.hexToByteArray()
    }

    fun store(dir: File, key: ByteArray) {
        require(key.size == 32) { "a wrapping key is 32 bytes" }
        val account = dir.absolutePath
        require('"' !in account && '\n' !in account) { "the folder path cannot be stored in the keychain" }
        val command = "add-generic-password -U -s $SERVICE -a \"$account\" -w ${key.toHexString()}\n"
        run(listOf("security", "-i"), stdin = command) ?: error("the keychain refused the key")
    }

    /** Runs the command with `stdin`; its standard output on success, `null` on a non-zero exit. */
    private fun run(command: List<String>, stdin: String? = null): String? {
        val process = ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.DISCARD).start()
        process.outputStream.use { out -> stdin?.let { out.write(it.toByteArray()) } }
        val text = process.inputStream.bufferedReader().readText()
        return if (process.waitFor() == 0) text else null
    }
}
