package com.capstone.vpn

import android.content.Context

/**
 * What android_vpn.AndroidTun asks of Android. Called from Python worker
 * threads (vpn_gui's "gui-start" / "gui-stop"), never from the UI thread.
 */
class VpnHost(private val context: Context) {

    /** Creates the TUN interface and returns its fd; Python owns (and closes) it from then on. */
    fun establish(address: String, prefix: Int, network: String, mtu: Int,
                  fullTunnel: Boolean, dnsServer: String): Int {
        val service = CapstoneVpnService.awaitRunning(context, 5_000)
            ?: throw IllegalStateException("Android did not start the VPN service.")
        return service.establish(address, prefix, network, mtu, fullTunnel, dnsServer)
    }

    /** The fd was closed (interface gone), so the service can stop. */
    fun release() = CapstoneVpnService.stop()
}
