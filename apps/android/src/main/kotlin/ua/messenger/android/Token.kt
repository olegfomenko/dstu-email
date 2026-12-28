package ua.messenger.android

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbManager
import android.system.Os
import androidx.core.content.ContextCompat
import androidx.core.content.IntentCompat
import java.io.File

/** The token's PKCS #11 library, shipped with the app's native libraries; set at start. */
var SISP11: String = "libsisp11.so"

/**
 * Held around every use of [SISP11] that loads the library: two at once (the token check polling
 * while an identity opens) would finalize it under the other.
 */
val TOKEN_LOCK = Any()

/** What a token call failed with, in the words the user needs; anything else as it came. */
fun tokenMessage(e: Exception): String {
    val text = e.message ?: e.toString()
    return when {
        "PIN is incorrect" in text -> "wrong PIN"
        "is “locked”" in text -> "the token is locked; contact your CA, as re-enrolment gives you a new UserID"
        "already been initialized" in text -> "the token is in use"
        else -> text
    }
}

/**
 * The DIAMOND 2000 on USB (OTG). Android lets an app reach a USB device only through a connection
 * the user allowed; sisp11 takes that connection's file descriptor from `ANDROID_SCARD_FD`, so it
 * is set before the library is loaded.
 */
object Usb {
    /** SpecInfoSystems' USB vendor ID, the DIAMOND token's. */
    private const val VENDOR = 0x316E
    private const val PERMISSION = "ua.messenger.android.USB_PERMISSION"

    private lateinit var manager: UsbManager
    private lateinit var context: Context
    private var connection: UsbDeviceConnection? = null

    /** What runs when the token is pulled out: an open token identity locks. */
    var onDetached: () -> Unit = {}

    /**
     * Called once at start: the token library's path, and the watch for the token pulled out. Other
     * USB devices coming and going leave the token's connection alone.
     */
    fun init(app: Context) {
        if (::context.isInitialized) return
        context = app.applicationContext
        manager = context.getSystemService(UsbManager::class.java)
        SISP11 = File(context.applicationInfo.nativeLibraryDir, "libsisp11.so").path
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, intent: Intent) {
                val device = IntentCompat.getParcelableExtra(intent, UsbManager.EXTRA_DEVICE, UsbDevice::class.java)
                if (intent.action == UsbManager.ACTION_USB_DEVICE_DETACHED && device?.vendorId == VENDOR) {
                    synchronized(TOKEN_LOCK) { close() }
                    onDetached()
                }
            }
        }
        ContextCompat.registerReceiver(
            context, receiver, IntentFilter(UsbManager.ACTION_USB_DEVICE_DETACHED), ContextCompat.RECEIVER_NOT_EXPORTED,
        )
    }

    /** The DIAMOND token plugged in, if one is. */
    fun device(): UsbDevice? = manager.deviceList.values.firstOrNull { it.vendorId == VENDOR }

    fun allowed(): Boolean = device()?.let { manager.hasPermission(it) } == true

    /** Asks the user to let the app use the token; Android shows its own dialog. */
    fun requestPermission() {
        val d = device() ?: return
        val intent = Intent(PERMISSION).setPackage(context.packageName)
        manager.requestPermission(d, PendingIntent.getBroadcast(context, 0, intent, PendingIntent.FLAG_MUTABLE))
    }

    /**
     * Opens the token for sisp11; call with [TOKEN_LOCK] held, before the library is loaded. Each
     * load gets a new connection: the one before may be gone with a token pulled out, or unusable
     * after a failed login.
     */
    fun open() {
        close()
        val d = device() ?: error("plug in your $DIAMOND")
        require(manager.hasPermission(d)) { "allow UA Messenger to use the token" }
        val c = manager.openDevice(d) ?: error("the token cannot be opened")
        Os.setenv("ANDROID_SCARD_FD", c.fileDescriptor.toString(), true)
        connection = c
    }

    /** The token is gone, or no longer needed: its connection closes. */
    fun close() {
        connection?.close()
        connection = null
    }
}

/** The only token model the app takes. */
const val DIAMOND = "DIAMOND 2000"
