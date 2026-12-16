package com.zerodpi.mobile

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class ZeroDpiProxyService : Service() {

    private val runtimeExecutor = Executors.newSingleThreadExecutor()
    private val sessionGen = AtomicLong(0L)
    private val proxyStartedNative = AtomicBoolean(false)
    private val mainHandler = Handler(Looper.getMainLooper())

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopProxyService()
            return START_NOT_STICKY
        }

        ensureNotificationChannel()
        val notification = buildNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }

        if (intent?.action == ACTION_REFRESH_NOTIFICATION) {
            return START_STICKY
        }

        val prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
        val legacyPrefs = getSharedPreferences(LEGACY_PREFS_NAME, MODE_PRIVATE)
        val incomingConfig = intent?.getStringExtra(EXTRA_CONFIG_JSON)?.takeIf { it.isNotBlank() }
        if (incomingConfig != null) {
            prefs.edit().putString(KEY_LAST_PROXY_CONFIG_JSON, incomingConfig).apply()
        }
        val configJson = incomingConfig
            ?: (prefs.getString(KEY_LAST_PROXY_CONFIG_JSON, null)
                ?: legacyPrefs.getString(KEY_LAST_PROXY_CONFIG_JSON, null))
                ?.takeIf { it.isNotBlank() }
                ?.let { NativeBridge.migrateLegacyProxyPort(it) }
            ?: NativeBridge.buildConfigJson(mode = "mode_a_standalone_proxy")
        val alreadyStarted = intent?.getBooleanExtra(EXTRA_ALREADY_STARTED, false) ?: false

        val gen = sessionGen.incrementAndGet()
        runtimeExecutor.execute {
            if (sessionGen.get() != gen) {
                return@execute
            }
            if (!alreadyStarted || !NativeBridge.stats().running) {
                val res = NativeBridge.start(configJson)
                if (res.optBoolean("ok", false) && sessionGen.get() == gen) {
                    proxyStartedNative.set(true)
                } else {
                    if (res.optBoolean("ok", false)) {
                        runCatching { NativeBridge.stop() }
                    }
                    mainHandler.post {
                        if (sessionGen.get() == gen) {
                            stopForeground(STOP_FOREGROUND_REMOVE)
                            stopSelf()
                        }
                    }
                }
            } else {
                proxyStartedNative.set(true)
            }
        }
        return START_STICKY
    }

    private fun stopProxyService() {
        sessionGen.incrementAndGet()
        if (proxyStartedNative.getAndSet(false) && !runtimeExecutor.isShutdown) {
            runtimeExecutor.execute {
                runCatching { NativeBridge.stop() }
            }
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        sessionGen.incrementAndGet()
        if (proxyStartedNative.getAndSet(false) && !runtimeExecutor.isShutdown) {
            runtimeExecutor.execute {
                runCatching { NativeBridge.stop() }
            }
        }
        runtimeExecutor.shutdown()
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

        val stopIntent = Intent(this, ZeroDpiProxyService::class.java).apply {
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
            .setContentTitle("ZeroDPI активен")
            .setContentText("SOCKS5 TLS-split + MTProto WS (127.0.0.1:14443)")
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
        const val ACTION_START = "com.zerodpi.mobile.ACTION_PROXY_START"
        const val ACTION_STOP = "com.zerodpi.mobile.ACTION_PROXY_STOP"
        const val ACTION_REFRESH_NOTIFICATION = "com.zerodpi.mobile.ACTION_REFRESH_NOTIFICATION"
        const val EXTRA_CONFIG_JSON = "extra_config_json"
        const val EXTRA_ALREADY_STARTED = "com.zerodpi.mobile.EXTRA_ALREADY_STARTED"

        private const val PREFS_NAME = "zerodpi_prefs"
        private const val LEGACY_PREFS_NAME = "zerodpi_mobile"
        private const val KEY_LAST_PROXY_CONFIG_JSON = "last_proxy_config_json"
        private const val CHANNEL_ID = "zerodpi_proxy_status_v2"
        private const val NOTIFICATION_ID = 8141
    }
}
