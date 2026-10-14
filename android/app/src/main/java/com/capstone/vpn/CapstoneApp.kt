package com.capstone.vpn

import android.app.Application

class CapstoneApp : Application() {
    override fun onCreate() {
        super.onCreate()
        VpnBridge.start(this)            // Python warms up while the UI loads
    }
}
