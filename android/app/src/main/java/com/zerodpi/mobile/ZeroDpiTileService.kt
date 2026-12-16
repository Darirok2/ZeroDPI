package com.zerodpi.mobile

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

class ZeroDpiTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        syncTileUi()
    }

    override fun onClick() {
        super.onClick()
        val stats = NativeBridge.stats()
        if (stats.running) {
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
            NativeBridge.stop()
            updateTile(running = false, modeWire = stats.mode)
            return
        }

        val prefs = getSharedPreferences("zerodpi_prefs", MODE_PRIVATE)
        val modeWire = prefs.getString("selected_mode", "mode_a_standalone_proxy")
            ?: "mode_a_standalone_proxy"
        if (modeWire == "mode_b_unified_vpn") {
            val prep = runCatching { VpnService.prepare(this) }.getOrNull()
            if (prep != null) {
                openMainUi()
                return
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
            startForegroundService(intent)
            updateTile(running = true, modeWire = modeWire)
        } else {
            val cfg = prefs.getString("last_proxy_config_json", null)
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
            startForegroundService(intent)
            updateTile(running = true, modeWire = modeWire)
        }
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
        val stats = NativeBridge.stats()
        updateTile(running = stats.running, modeWire = stats.mode)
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
