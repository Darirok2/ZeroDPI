package com.zerodpi.mobile

import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.ParcelFileDescriptor

class ZeroDpiVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Mode B TUN packet pump is disabled until TUN->SOCKS5 dataplane is wired.
        // Never establish a blackhole TUN interface that captures 0.0.0.0/0 without forwarding.
        stopVpn()
        return START_NOT_STICKY
    }

    @Suppress("unused")
    private fun applyDisallowedPackages(builder: Builder) {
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
    }

    private fun stopVpn() {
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
        try {
            vpnInterface?.close()
        } catch (_: Throwable) {
        }
        vpnInterface = null
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "com.zerodpi.mobile.ACTION_START"
        const val ACTION_STOP = "com.zerodpi.mobile.ACTION_STOP"
        const val EXTRA_CONFIG_JSON = "extra_config_json"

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
