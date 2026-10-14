plugins {
    id("com.android.application") version "8.13.2" apply false
    id("org.jetbrains.kotlin.android") version "2.1.0" apply false
    // Chaquopy runs CPython 3.11 inside the app, so the phone uses the SAME
    // vpn_client.py / handshake.py / crypto_utils.py as the laptop and the Pi.
    id("com.chaquo.python") version "17.0.0" apply false
}
