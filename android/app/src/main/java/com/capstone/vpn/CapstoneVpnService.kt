package com.capstone.vpn

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.SystemClock
import kotlin.concurrent.thread

/**
 * Android's equivalent of Wintun / /dev/net/tun: the only way an app can get a
 * TUN interface without root. It just creates the interface; every packet is
 * read, encrypted and sent by vpn_client.VPNClient in Python, as on the laptop.
 */
class CapstoneVpnService : VpnService() {

    companion object {
        private val lock = Object()
        @Volatile private var running: CapstoneVpnService? = null

        /** Starts the service if needed and waits until onCreate() has run. */
        fun awaitRunning(context: Context, timeoutMs: Long): CapstoneVpnService? {
            running?.let { return it }
            context.startService(Intent(context, CapstoneVpnService::class.java))
            val deadline = SystemClock.uptimeMillis() + timeoutMs
            synchronized(lock) {
                while (running == null) {
                    val left = deadline - SystemClock.uptimeMillis()
                    if (left <= 0) break
                    lock.wait(left)
                }
                return running
            }
        }

        fun stop() {
            running?.stopSelf()
        }
    }

    override fun onCreate() {
        super.onCreate()
        synchronized(lock) {
            running = this
            lock.notifyAll()
        }
    }

    override fun onDestroy() {
        synchronized(lock) { if (running === this) running = null }
        super.onDestroy()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == SERVICE_INTERFACE) {
            // Started by Android itself (Always-on VPN, e.g. at boot): bring the
            // tunnel up without the UI. The app can be opened later to watch it.
            VpnBridge.start(application)
            thread(name = "always-on-connect") {
                if (VpnBridge.awaitReady(20_000)) VpnBridge.call("connect")
            }
        }
        return START_NOT_STICKY
    }

    /**
     * Same address / MTU as the laptop's adapter. Split tunnel routes only the
     * tunnel subnet (10.8.0.0/24); full tunnel routes everything and moves DNS
     * to the server's forwarder.
     */
    fun establish(address: String, prefix: Int, network: String, mtu: Int,
                  fullTunnel: Boolean, dnsServer: String): Int {
        val builder = Builder()
            .setSession("CapstoneVPN")
            .setMtu(mtu)
            .addAddress(address, prefix)
            .setConfigureIntent(
                PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
                    PendingIntent.FLAG_IMMUTABLE))
        // The app's own sockets (the encrypted UDP to the server, the mDNS
        // lookup) bypass the tunnel, so the VPN can never loop into itself.
        builder.addDisallowedApplication(packageName)
        if (fullTunnel) {
            builder.addRoute("0.0.0.0", 0)
            // The tunnel carries IPv4 only. Routing IPv6 in too means vpn_client
            // drops it locally instead of it leaving the phone outside the VPN.
            builder.addAddress("fd00:808::2", 64)
            builder.addRoute("::", 0)
            builder.addDnsServer(dnsServer)          // server's DNS forwarder: no DNS leak
        } else {
            builder.addRoute(network, prefix)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false)
        val pfd = builder.establish()
            ?: throw IllegalStateException("Android has not given CapstoneVPN the VPN permission.")
        return pfd.detachFd()
    }

    /** The user switched the VPN off in Settings, or another VPN app took over. */
    override fun onRevoke() {
        VpnBridge.call("on_revoked")
        super.onRevoke()
    }
}
