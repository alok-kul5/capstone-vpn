package com.capstone.vpn

import android.content.Context
import android.net.wifi.WifiManager
import android.util.Log
import com.chaquo.python.PyObject
import com.chaquo.python.Python
import com.chaquo.python.android.AndroidPlatform
import org.json.JSONObject
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/**
 * The app's one Python runtime (Chaquopy) and the calls into android_vpn.py.
 *
 * Every call returns the same JSON that vpn_gui.GuiApi returns to pywebview on
 * the laptop, so ui/client/client.js can't tell the two apart.
 */
object VpnBridge {
    private const val TAG = "CapstoneVPN"
    private val ready = CountDownLatch(1)
    private var started = false
    @Volatile private var module: PyObject? = null
    @Volatile var startError: String? = null
        private set
    private var multicastLock: WifiManager.MulticastLock? = null

    val isReady: Boolean get() = module != null

    /**
     * Starts Python (on the calling thread: Application / Activity / Service
     * onCreate, i.e. the main thread) and builds the controller on a worker
     * thread, because resolving alok.local can take a second or two.
     */
    @Synchronized
    fun start(context: Context) {
        if (started) return
        started = true
        val app = context.applicationContext
        try {
            if (!Python.isStarted()) Python.start(AndroidPlatform(app))
        } catch (t: Throwable) {
            Log.e(TAG, "Python start failed", t)
            startError = t.toString()
            ready.countDown()
            return
        }
        thread(name = "python-init") {
            try {
                holdMulticastLock(app)
                val deviceDir = installDeviceBundle(app)
                val m = Python.getInstance().getModule("android_vpn")
                m.callAttr("init", deviceDir.absolutePath, VpnHost(app), deviceName())
                module = m
            } catch (t: Throwable) {
                Log.e(TAG, "Python start failed", t)
                startError = t.toString()
            } finally {
                ready.countDown()
            }
        }
    }

    fun awaitReady(timeoutMs: Long): Boolean =
        ready.await(timeoutMs, TimeUnit.MILLISECONDS) && module != null

    /** Calls android_vpn.<fn>(args). Returns null while Python is still starting. */
    fun call(fn: String, vararg args: Any?): String? {
        val m = module ?: return null
        return try {
            m.callAttr(fn, *args).toString()
        } catch (t: Throwable) {
            Log.e(TAG, "android_vpn.$fn failed", t)
            JSONObject().put("ok", false).put("error", t.message ?: t.toString()).toString()
        }
    }

    /**
     * The app's private folder (no other app can read it) for this phone's files:
     *   server.pub   the Pi's public key, from the APK (refreshed every start)
     *   client.conf  the server address, from the APK the first time only; the
     *                app adds the tunnel address after signing in
     *   client.key   made ON the phone at first sign-in; it never leaves it
     */
    private fun installDeviceBundle(context: Context): File {
        val dir = File(context.filesDir, "device").apply { mkdirs() }
        for (name in context.assets.list("device").orEmpty()) {
            val target = File(dir, name)
            val copy = when (name) {
                "server.pub" -> true
                "client.conf" -> !target.exists()
                else -> false
            }
            if (copy) context.assets.open("device/$name").use { input ->
                target.outputStream().use { input.copyTo(it) }
            }
        }
        return dir
    }

    /** "Google Pixel 8": the name the Pi shows for this phone (editable on the sign-in sheet). */
    private fun deviceName(): String {
        val maker = android.os.Build.MANUFACTURER.orEmpty().replaceFirstChar { it.uppercase() }
        val model = android.os.Build.MODEL.orEmpty()
        val name = if (model.startsWith(maker, ignoreCase = true)) model else "$maker $model"
        return name.trim().ifEmpty { "Android phone" }.take(32)
    }

    /** Android drops multicast on Wi-Fi unless an app asks; vpn_client's mDNS lookup of alok.local needs it. */
    private fun holdMulticastLock(context: Context) {
        val wifi = context.getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return
        multicastLock = wifi.createMulticastLock("capstonevpn-mdns").apply {
            setReferenceCounted(false)
            acquire()
        }
    }
}
