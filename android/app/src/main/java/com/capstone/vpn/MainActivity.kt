package com.capstone.vpn

import android.annotation.SuppressLint
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.pm.ApplicationInfo
import android.graphics.Color
import android.net.VpnService
import android.os.Bundle
import android.view.View
import android.webkit.JavascriptInterface
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.webkit.WebViewAssetLoader
import org.json.JSONObject
import java.io.ByteArrayInputStream
import kotlin.concurrent.thread

/**
 * One full-screen WebView showing the desktop app's own UI (ui/client/index.html,
 * bundled in the APK). The only addition is assets/android/bridge.js, which
 * gives client.js the `window.pywebview.api` it expects, backed by [JsApi].
 */
class MainActivity : ComponentActivity() {

    private lateinit var web: WebView
    @Volatile private var insetsJson = """{"top":0,"right":0,"bottom":0,"left":0}"""

    /** Android's own "Connection request" dialog: the phone's version of the UAC prompt. */
    private val askVpnPermission =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            thread(name = "vpn-consent") {
                if (result.resultCode == RESULT_OK) VpnBridge.call("connect")
                else VpnBridge.call("report_error",
                    "Android's VPN permission was declined. Tap Connect and choose OK to allow CapstoneVPN.")
            }
        }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        // Edge to edge: the sunrise sky runs behind the status and gesture bars,
        // bridge.js keeps the app column clear of them.
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.light(Color.TRANSPARENT, Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.light(Color.TRANSPARENT, Color.TRANSPARENT),
        )
        super.onCreate(savedInstanceState)
        VpnBridge.start(application)

        if (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0) {
            WebView.setWebContentsDebuggingEnabled(true)
        }
        web = WebView(this).apply {
            setBackgroundColor(0xFFFF9330.toInt())            // --sun-3: no white flash on start
            overScrollMode = View.OVER_SCROLL_NEVER
            isVerticalScrollBarEnabled = false
            isHorizontalScrollBarEnabled = false
        }
        setContentView(web)

        web.settings.apply {
            javaScriptEnabled = true
            allowFileAccess = false                            // only the bundled UI, via the asset loader
            allowContentAccess = false
            textZoom = 100                                     // same sizes as the desktop design
        }

        // The UI is served from the APK at https://appassets.androidplatform.net/assets/...
        // (a secure origin, no network involved); index.html gets bridge.js added.
        val assets = WebViewAssetLoader.AssetsPathHandler(this)
        val loader = WebViewAssetLoader.Builder()
            .addPathHandler("/assets/") { path ->
                if (path == "ui/client/index.html") patchedIndex() else assets.handle(path)
            }
            .build()
        web.webViewClient = object : WebViewClient() {
            override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse? =
                loader.shouldInterceptRequest(request.url)

            // The UI never navigates; nothing can take this WebView (and its bridge) elsewhere.
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest) = true
        }
        web.addJavascriptInterface(JsApi(), "CapstoneAndroid")

        ViewCompat.setOnApplyWindowInsetsListener(web) { _, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout())
            val d = resources.displayMetrics.density
            insetsJson = JSONObject()
                .put("top", bars.top / d).put("right", bars.right / d)
                .put("bottom", bars.bottom / d).put("left", bars.left / d)
                .toString()
            web.evaluateJavascript("window.__capstoneInsets && window.__capstoneInsets($insetsJson)", null)
            WindowInsetsCompat.CONSUMED
        }

        web.loadUrl("https://appassets.androidplatform.net/assets/ui/client/index.html")
        reportPythonStartFailure()
    }

    /** ui/client/index.html with the Android bridge loaded before the UI scripts. */
    private fun patchedIndex(): WebResourceResponse {
        val html = assets.open("ui/client/index.html").bufferedReader().use { it.readText() }
        val tag = """<script src="/assets/android/bridge.js"></script>"""
        val marker = """<script src="../js/motion.js"></script>"""
        val patched = if (marker in html) html.replace(marker, "$tag\n$marker")
                      else html.replace("</head>", "$tag\n</head>")
        return WebResourceResponse("text/html", "utf-8", ByteArrayInputStream(patched.toByteArray()))
    }

    /** If Python itself can't start there is no snapshot to show, so say it natively. */
    private fun reportPythonStartFailure() = thread(name = "python-watch") {
        if (!VpnBridge.awaitReady(60_000)) {
            val why = VpnBridge.startError ?: "Python did not start within 60 s."
            runOnUiThread {
                if (!isFinishing) AlertDialog.Builder(this)
                    .setTitle("CapstoneVPN could not start")
                    .setMessage(why)
                    .setPositiveButton("OK", null)
                    .show()
            }
        }
    }

    override fun onResume() {
        super.onResume()
        web.onResume()
    }

    override fun onPause() {
        web.onPause()
        super.onPause()
    }

    override fun onDestroy() {
        // Closing the screen does not disconnect: like any Android VPN, the tunnel
        // keeps running in the service until Disconnect (or Settings) stops it.
        web.destroy()
        super.onDestroy()
    }

    /**
     * window.CapstoneAndroid: what bridge.js maps onto pywebview's API names.
     * Called on the WebView's JS thread; each call returns JSON from android_vpn.py.
     */
    inner class JsApi {
        private val starting = """{"ok":false,"error":"CapstoneVPN is still starting; try again in a moment."}"""

        @JavascriptInterface
        fun status(): String? = VpnBridge.call("status")

        @JavascriptInterface
        fun connect(): String {
            if (!VpnBridge.isReady) return starting
            val consent = VpnService.prepare(this@MainActivity)
                ?: return VpnBridge.call("connect") ?: starting
            runOnUiThread { askVpnPermission.launch(consent) }
            return """{"ok":true}"""
        }

        @JavascriptInterface
        fun disconnect(): String = VpnBridge.call("disconnect") ?: starting

        @JavascriptInterface
        fun setRouting(full: Boolean, kill: Boolean): String =
            VpnBridge.call("set_routing", full, kill) ?: starting

        @JavascriptInterface
        fun ackFatal(): String = VpnBridge.call("ack_fatal") ?: starting

        /** First launch: make this phone's key and register it with the Pi (vpn_gui sign_in). */
        @JavascriptInterface
        fun signIn(user: String, password: String, device: String): String =
            VpnBridge.call("sign_in", user, password, device) ?: starting

        @JavascriptInterface
        fun insets(): String = insetsJson

        @JavascriptInterface
        fun copy(text: String): Boolean {
            val cm = getSystemService(CLIPBOARD_SERVICE) as? ClipboardManager ?: return false
            cm.setPrimaryClip(ClipData.newPlainText("CapstoneVPN key fingerprint", text))
            return true
        }
    }
}
