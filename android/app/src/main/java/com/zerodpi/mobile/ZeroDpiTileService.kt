package com.zerodpi.mobile

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import java.util.concurrent.Executors

class ZeroDpiTileService : TileService() {

    private val executor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())

    override fun onStartListening() {
        super.onStartListening()
        syncTileUi()
    }

    override fun onClick() {
        super.onClick()
        if (executor.isShutdown) return
        executor.execute {
            val stats = runCatching { NativeBridge.stats() }.getOrDefault(MobileStats())
            if (stats.running) {
                mainHandler.post {
                    runCatching {
                        startService(
                            Intent(this, ZeroDpiVpnService::class.java).apply {
                                action = ZeroDpiVpnService.ACTION_STOP
                                putExtra(ZeroDpiVpnService.EXTRA_STOP_NATIVE, false)
                            },
                        )
                    }
                    runCatching {
                        startService(
                            Intent(this, ZeroDpiProxyService::class.java).apply {
                                action = ZeroDpiProxyService.ACTION_STOP
                            },
                        )
                    }
                    updateTile(running = false, modeWire = stats.mode)
                }
                runCatching { NativeBridge.stop() }
                return@execute
            }

            val prefs = getSharedPreferences("zerodpi_prefs", MODE_PRIVATE)
            val legacyPrefs = getSharedPreferences("zerodpi_mobile", MODE_PRIVATE)
            val modeWire = prefs.getString("selected_mode", "mode_a_standalone_proxy")
                ?: "mode_a_standalone_proxy"
            if (modeWire == "mode_b_unified_vpn") {
                val prep = runCatching { VpnService.prepare(this) }.getOrNull()
                if (prep != null) {
                    mainHandler.post { openMainUi() }
                    return@execute
                }
                val cfg = prefs.getString("last_vpn_config_json", null)
                    ?.takeIf { it.isNotBlank() }
                    ?.let { NativeBridge.migrateLegacyProxyPort(it) }
                    ?: NativeBridge.buildConfigJson(
                        mode = "mode_b_unified_vpn",
                        tgProxyEnabled = prefs.getBoolean("tg_proxy_enabled", true),
                        tgRelayUrl = prefs.getString("tg_relay_url", null),
                        enableDoh = prefs.getBoolean("enable_doh", true),
                    )
                val intent = Intent(this, ZeroDpiVpnService::class.java).apply {
                    action = ZeroDpiVpnService.ACTION_START
                    putExtra(ZeroDpiVpnService.EXTRA_CONFIG_JSON, cfg)
                }
                mainHandler.post {
                    val launched = runCatching { startForegroundService(intent) }.isSuccess
                    if (launched) {
                        updateTile(running = true, modeWire = modeWire)
                    } else {
                        openMainUi()
                    }
                }
            } else {
                val rawSaved = prefs.getString("last_proxy_config_json", null)
                    ?: legacyPrefs.getString("last_proxy_config_json", null)
                val cfg = rawSaved
                    ?.takeIf { it.isNotBlank() }
                    ?.let { NativeBridge.migrateLegacyProxyPort(it) }
                    ?: NativeBridge.buildConfigJson(
                        mode = modeWire,
                        tgProxyEnabled = prefs.getBoolean("tg_proxy_enabled", true),
                        tgRelayUrl = prefs.getString("tg_relay_url", null),
                        enableDoh = prefs.getBoolean("enable_doh", true),
                    )
                val intent = Intent(this, ZeroDpiProxyService::class.java).apply {
                    putExtra(ZeroDpiProxyService.EXTRA_CONFIG_JSON, cfg)
                }
                mainHandler.post {
                    val launched = runCatching { startForegroundService(intent) }.isSuccess
                    if (launched) {
                        updateTile(running = true, modeWire = modeWire)
                    } else {
                        openMainUi()
                    }
                }
            }
        }
    }

    override fun onDestroy() {
        executor.shutdown()
        super.onDestroy()
    }

    private fun openMainUi() {
        val intent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pending = PendingIntent.getActivity(
                this,
                101,
                intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            startActivityAndCollapse(pending)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }

    private fun syncTileUi() {
        if (executor.isShutdown) return
        executor.execute {
            val stats = runCatching { NativeBridge.stats() }.getOrDefault(MobileStats())
            mainHandler.post {
                updateTile(running = stats.running, modeWire = stats.mode)
            }
        }
    }

    private fun updateTile(running: Boolean, modeWire: String) {
        val tile = qsTile ?: return
        tile.label = "ZeroDPI"
        tile.state = if (running) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when {
                !running -> "Выкл"
                modeWire == "mode_b_unified_vpn" -> "Mode B VPN"
                modeWire == "mode_c_happ_chain" -> "Mode C Happ"
                else -> "Mode A SOCKS5"
            }
        }
        tile.updateTile()
    }
}
