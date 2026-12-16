package com.zerodpi.mobile

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.util.Log
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class ZeroDpiVpnService : VpnService() {

    private val executor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())
    private val sessionGen = AtomicLong(0)
    private val vpnStartedNative = AtomicBoolean(false)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            val stopNative = intent.getBooleanExtra(EXTRA_STOP_NATIVE, true)
            stopVpnService(stopNative)
            return START_NOT_STICKY
        }

        ensureNotificationChannel()
        startForegroundCompat(buildNotification())

        val prefs = getSharedPreferences("zerodpi_prefs", MODE_PRIVATE)
        val incomingConfig = intent?.getStringExtra(EXTRA_CONFIG_JSON)?.takeIf { it.isNotBlank() }
        val configJson = if (incomingConfig != null) {
            val migrated = NativeBridge.migrateLegacyProxyPort(incomingConfig)
            prefs.edit().putString("last_vpn_config_json", migrated).apply()
            migrated
        } else {
            prefs.getString("last_vpn_config_json", null)
                ?.takeIf { it.isNotBlank() }
                ?.let { NativeBridge.migrateLegacyProxyPort(it) }
                ?: NativeBridge.buildConfigJson(
                    mode = "mode_b_unified_vpn",
                    tgProxyEnabled = prefs.getBoolean("tg_proxy_enabled", true),
                    tgRelayUrl = prefs.getString("tg_relay_url", null),
                    strategyShareCode = null,
                    disallowedPackages = DEFAULT_DISALLOWED_ANDROID_PACKAGES,
                )
        }

        val gen = sessionGen.incrementAndGet()
        executor.execute {
            if (sessionGen.get() != gen) return@execute

            if (!NativeBridge.isLoaded) {
                Log.e(TAG, "NativeBridge is not loaded; aborting Mode B TUN start")
                mainHandler.post {
                    if (sessionGen.get() == gen) {
                        stopForegroundAndSelf()
                    }
                }
                return@execute
            }

            runCatching { NativeBridge.stop() }
            vpnStartedNative.set(false)

            val builder = Builder()
                .setSession("ZeroDPI")
                .setMtu(1500)
                .addAddress("10.88.0.2", 32)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("1.1.1.1")
                .addDnsServer("8.8.8.8")
            applyDisallowedPackages(builder, configJson)

            val pfd = runCatching { builder.establish() }.getOrNull()
            if (pfd == null) {
                Log.w(TAG, "VpnService.Builder.establish() returned null (missing consent or revoked)")
                mainHandler.post {
                    if (sessionGen.get() == gen) {
                        stopForegroundAndSelf()
                    }
                }
                return@execute
            }

            // Immediately hand exclusive fd ownership to Rust (`OwnedFd`); never close `rawFd` in Kotlin.
            val rawFd = pfd.detachFd()
            val res = runCatching { NativeBridge.startVpnTun(this, rawFd, configJson) }
                .getOrElse { err ->
                    Log.e(TAG, "NativeBridge.startVpnTun threw: ${err.message}")
                    mainHandler.post {
                        if (sessionGen.get() == gen) {
                            stopForegroundAndSelf()
                        }
                    }
                    return@execute
                }

            if (sessionGen.get() != gen) {
                Log.i(TAG, "Mode B TUN start superseded by newer session; stopping")
                runCatching { NativeBridge.stop() }
                return@execute
            }

            if (!res.optBoolean("ok", false)) {
                Log.e(TAG, "Mode B TUN failed to start: ${res.optString("error")}")
                mainHandler.post {
                    if (sessionGen.get() == gen) {
                        stopForegroundAndSelf()
                    }
                }
                return@execute
            }

            vpnStartedNative.set(true)
            Log.i(TAG, "Mode B TUN started on ${res.optString("listen_addr")}")
        }

        return START_STICKY
    }

    private fun applyDisallowedPackages(builder: Builder, configJson: String) {
        val disallowed = linkedSetOf<String>()
        disallowed.add(packageName)

        val configured = runCatching {
            val root = org.json.JSONObject(configJson)
            if (root.has("disallowed_packages") && !root.isNull("disallowed_packages")) {
                val arr = root.optJSONArray("disallowed_packages")
                if (arr != null) {
                    buildList<String> {
                        for (i in 0 until arr.length()) {
                            val pkg = arr.optString(i, "").trim()
                            if (pkg.isNotEmpty()) add(pkg)
                        }
                    }
                } else {
                    null
                }
            } else {
                null
            }
        }.getOrNull()

        if (configured != null) {
            disallowed.addAll(configured)
        } else {
            disallowed.addAll(DEFAULT_DISALLOWED_ANDROID_PACKAGES)
            disallowed.addAll(NativeBridge.defaultDisallowedPackages())
        }

        for (pkg in disallowed) {
            try {
                builder.addDisallowedApplication(pkg)
            } catch (_: PackageManager.NameNotFoundException) {
                // Package is not installed on this device; skip safely.
            }
        }
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun stopForegroundAndSelf() {
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun stopVpnService(stopNative: Boolean) {
        val gen = sessionGen.incrementAndGet()
        val wasStarted = vpnStartedNative.getAndSet(false)
        val shouldStopNative = stopNative && wasStarted
        if (shouldStopNative && !executor.isShutdown) {
            executor.execute {
                runCatching { NativeBridge.stop() }
                mainHandler.post {
                    if (sessionGen.get() == gen) {
                        stopForegroundAndSelf()
                    }
                }
            }
        } else {
            stopForegroundAndSelf()
        }
    }

    override fun onRevoke() {
        stopVpnService(stopNative = true)
        super.onRevoke()
    }

    override fun onDestroy() {
        sessionGen.incrementAndGet()
        if (vpnStartedNative.getAndSet(false) && !executor.isShutdown) {
            executor.execute {
                runCatching { NativeBridge.stop() }
            }
        }
        executor.shutdown()
        super.onDestroy()
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                "ZeroDPI Proxy",
                NotificationManager.IMPORTANCE_DEFAULT,
            ).apply {
                setSound(null, null)
                enableVibration(false)
                enableLights(false)
                setShowBadge(false)
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
            }
            manager?.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(): Notification {
        val openIntent = Intent(this, MainActivity::class.java)
        val pendingOpen = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

        val stopIntent = Intent(this, ZeroDpiVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val pendingStop = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        builder
            .setContentTitle("ZeroDPI VPN активен")
            .setContentText("Mode B · Локальный DPI-туннель (TCP + DNS)")
            .setSmallIcon(R.drawable.ic_launcher_monochrome)
            .setContentIntent(pendingOpen)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setVisibility(Notification.VISIBILITY_PUBLIC)
            .setOnlyAlertOnce(true)
            .addAction(
                Notification.Action.Builder(
                    null,
                    "Остановить",
                    pendingStop,
                ).build(),
            )
            .setOngoing(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            builder.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
        }

        return builder.build()
    }

    companion object {
        private const val TAG = "ZeroDpiVpnService"
        private const val CHANNEL_ID = "zerodpi_proxy_status_v2"
        private const val NOTIFICATION_ID = 8142

        const val ACTION_START = "com.zerodpi.mobile.ACTION_START"
        const val ACTION_STOP = "com.zerodpi.mobile.ACTION_STOP"
        const val EXTRA_CONFIG_JSON = "extra_config_json"
        const val EXTRA_STOP_NATIVE = "extra_stop_native"

        val DEFAULT_DISALLOWED_ANDROID_PACKAGES = listOf(
            "ru.sberbankmobile",
            "com.idamob.tinkoff.android",
            "ru.vtb24.mobilebanking.android",
            "ru.alfabank.mobile.android",
            "ru.gazprombank.android.mobilebank.app",
            "ru.raiffeisennews",
            "ru.bspb",
            "ru.sovcombank.halva",
            "ru.gosuslugi.pos",
            "ru.rostel",
            "ru.nalog.lkfl",
            "com.wildberries.ru",
            "ru.ozon.app.android",
            "com.avito.android",
            "ru.yandex.market",
            "com.dts.freefireth",
            "com.tencent.ig",
            "com.riotgames.league.wildrift",
            "com.mobile.legends",
            "com.activision.callofduty.shooter",
            "com.supercell.brawlstars",
            "com.miHoYo.GenshinImpact",
        )
    }
}
