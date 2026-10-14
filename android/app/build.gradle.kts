// CapstoneVPN for Android.
//
// Nothing of the desktop app is re-created here. At build time we copy in:
//   ../ui/                      -> assets/ui/   (the exact Sunrise UI: HTML, CSS, JS, fonts)
//   ../{vpn_client,vpn_gui,handshake,crypto_utils,killswitch}.py -> the app's Python
//   ../server.pub + android/device/client.conf -> assets/device/ (the Pi's PUBLIC key and
//                                 address; each phone makes its own private key and signs in)
// so the APK always matches the laptop app and the protocol code on the Pi.
import java.io.File

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("com.chaquo.python")
}

val projectRootDir: File = rootDir.parentFile                    // C:\...\VPN
val deviceDir: File = rootDir.resolve(providers.gradleProperty("capstone.deviceDir").getOrElse("device"))
val genDir = layout.buildDirectory.dir("generated/capstone")

// The protocol + GUI controller, byte-for-byte the files the laptop runs.
val syncVpnPython by tasks.registering(Sync::class) {
    from(projectRootDir) {
        include("vpn_client.py", "vpn_gui.py", "handshake.py", "crypto_utils.py", "killswitch.py")
    }
    into(genDir.map { it.dir("python") })
}

// The desktop UI (no design references / screenshots / Pi dashboard).
val syncUiAssets by tasks.registering(Sync::class) {
    from(projectRootDir.resolve("ui")) {
        exclude("reference/**", "screenshots/**", "dashboard/**")
        into("ui")
    }
    from(projectRootDir) {
        include("server.pub")                // public: identical in every APK
        into("device")
    }
    from(deviceDir) {
        include("client.conf")               // server address template; never client.key
        into("device")
    }
    into(genDir.map { it.dir("assets") })
}

android {
    namespace = "com.capstone.vpn"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.capstone.vpn"
        minSdk = 24                      // Chaquopy's cryptography wheels need API 24+
        targetSdk = 35
        versionCode = 1
        versionName = "2.0"
        ndk {
            // phones (64-bit ARM) + the x86_64 emulator; Chaquopy has no 32-bit build for 3.13
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            // Sideloaded capstone build: sign with the local debug key so the
            // release APK installs without setting up a keystore.
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    sourceSets["main"].assets.srcDir(genDir.map { it.dir("assets") })

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }

    applicationVariants.all {
        val variantName = name.replaceFirstChar { it.uppercase() }
        outputs.all {
            (this as com.android.build.gradle.internal.api.BaseVariantOutputImpl).outputFileName =
                "CapstoneVPN-${versionName}-${name}.apk"
        }
        tasks.named("merge${variantName}Assets") { dependsOn(syncUiAssets) }
    }
}

// Python 3.13, as on the Pi. Its Android cryptography build is 16 KB-page aligned
// (the 3.11 one isn't, and would crash on 16 KB-page phones). The build needs a
// host Python 3.13: the portable one in android/.buildpython (see android/README.md),
// else `py -3.13`.
val portablePython: File = rootDir.resolve(".buildpython/tools/python.exe")

chaquopy {
    defaultConfig {
        version = "3.13"
        if (portablePython.exists()) buildPython(portablePython.path) else buildPython("py", "-3.13")
        pip {
            install("cryptography==42.0.8")      // newest Android build; same API we use
        }
    }
    sourceSets {
        getByName("main") {
            srcDir("src/main/python")            // android_vpn.py (the Android glue)
            srcDir(genDir.map { it.dir("python") }.get().asFile)
        }
    }
}

// Every Chaquopy task that reads Python sources must run after the copy.
tasks.configureEach {
    if (name.contains("Python", ignoreCase = false) && name != "syncVpnPython") {
        dependsOn(syncVpnPython)
    }
    if (name.contains("Lint") || name.startsWith("lint")) {        // lint reads the asset dirs too
        dependsOn(syncUiAssets)
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.activity:activity-ktx:1.9.3")
    implementation("androidx.webkit:webkit:1.12.1")
}
