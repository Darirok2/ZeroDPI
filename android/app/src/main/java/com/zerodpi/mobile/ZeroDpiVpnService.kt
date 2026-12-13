package com.zerodpi.mobile

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor

class ZeroDpiVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            return START_NOT_STICKY
        }

        val configJson = intent?.getStringExtra(EXTRA_CONFIG_JSON)
            ?: NativeBridge.buildConfigJson(mode = "mode_b_unified_vpn")

        ensureNotificationChannel()
        startForeground(NOTIFICATION_ID, buildNotification())

        establishVpnTunnel()
        NativeBridge.start(configJson)
        return START_STICKY
    }

    private fun establishVpnTunnel() {
        vpnInterface?.close()
        vpnInterface = null

        val builder = Builder()
            .setSession("ZeroDPI VPN")
            .setMtu(1400)
            .addAddress("10.200.0.1", 24)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("1.1.1.1")

        val disallowed = linkedSetOf<String>()
        disallowed.add(packageName)
        disallowed.addAll(DEFAULT_DISALLOWED_ANDROID_PACKAGES)
        disallowed.addAll(NativeBridge.defaultDisallowedPackages())

        for (pkg in disallowed) {
            try {
                builder.addDisallowedApplication(pkg)
            } catch (_: PackageManager.NameNotFoundException) {
                // Package is not installed on this device; skip safely.
            }
        }

        vpnInterface = builder.establish()
    }

    private fun stopVpn() {
        NativeBridge.stop()
        try {
            vpnInterface?.close()
        } catch (_: Throwable) {
        }
        vpnInterface = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        NativeBridge.stop()
        try {
            vpnInterface?.close()
        } catch (_: Throwable) {
        }
        vpnInterface = null
        super.onDestroy()
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                "ZeroDPI VPN",
                NotificationManager.IMPORTANCE_LOW,
            )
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

        return builder
            .setContentTitle("ZeroDPI Active")
            .setContentText("Mode B unified VPN + local TLS/TG WS desync")
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentIntent(pendingOpen)
            .addAction(
                Notification.Action.Builder(
                    null,
                    "Stop",
                    pendingStop,
                ).build(),
            )
            .setOngoing(true)
            .build()
    }

    companion object {
        const val ACTION_START = "com.zerodpi.mobile.ACTION_START"
        const val ACTION_STOP = "com.zerodpi.mobile.ACTION_STOP"
        const val EXTRA_CONFIG_JSON = "extra_config_json"

        private const val CHANNEL_ID = "zerodpi_vpn_channel"
        private const val NOTIFICATION_ID = 8140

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
