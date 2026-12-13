package com.zerodpi.mobile

import org.json.JSONArray
import org.json.JSONObject

data class MobileStats(
    val running: Boolean = false,
    val mode: String = "mode_a_standalone_proxy",
    val connectionsTotal: Long = 0L,
    val tgWsConnections: Long = 0L,
    val splitHellosSent: Long = 0L,
    val bytesTx: Long = 0L,
    val bytesRx: Long = 0L,
)

object NativeBridge {
    @Volatile
    var isLoaded: Boolean = false
        private set

    init {
        isLoaded = try {
            System.loadLibrary("zerodpi_mobile")
            true
        } catch (_: UnsatisfiedLinkError) {
            false
        }
    }

    external fun nativeVersion(): String

    external fun nativeValidateConfigJson(cfgJson: String): String

    external fun nativeStartJson(cfgJson: String): String

    external fun nativeStop(): String

    external fun nativeStatsJson(): String

    external fun nativeExportHappChainJson(cfgJson: String): String

    external fun nativeImportSyncBundleJson(bundleJson: String): String

    external fun nativeDefaultDisallowedPackagesJson(): String

    fun version(): String =
        if (!isLoaded) "unavailable" else runCatching { nativeVersion() }.getOrDefault("unavailable")

    fun validateConfig(cfgJson: String): JSONObject =
        invokeJson { nativeValidateConfigJson(cfgJson) }

    fun start(cfgJson: String): JSONObject =
        invokeJson { nativeStartJson(cfgJson) }

    fun stop(): JSONObject =
        invokeJson { nativeStop() }

    fun stats(): MobileStats {
        val obj = invokeJson { nativeStatsJson() }
        if (!obj.optBoolean("ok", false)) {
            return MobileStats()
        }
        return MobileStats(
            running = obj.optBoolean("running", false),
            mode = obj.optString("mode", "mode_a_standalone_proxy"),
            connectionsTotal = obj.optLong("connections_total", 0L),
            tgWsConnections = obj.optLong("tg_ws_connections", 0L),
            splitHellosSent = obj.optLong("split_hellos_sent", 0L),
            bytesTx = obj.optLong("bytes_tx", 0L),
            bytesRx = obj.optLong("bytes_rx", 0L),
        )
    }

    fun exportHappChain(cfgJson: String): JSONObject =
        invokeJson { nativeExportHappChainJson(cfgJson) }

    fun importSyncBundle(bundleJson: String): JSONObject =
        invokeJson { nativeImportSyncBundleJson(bundleJson) }

    fun defaultDisallowedPackages(): List<String> {
        val obj = invokeJson { nativeDefaultDisallowedPackagesJson() }
        if (!obj.optBoolean("ok", false)) {
            return emptyList()
        }
        val arr = obj.optJSONArray("packages") ?: return emptyList()
        return buildList {
            for (i in 0 until arr.length()) {
                val pkg = arr.optString(i, "").trim()
                if (pkg.isNotEmpty()) {
                    add(pkg)
                }
            }
        }
    }

    fun buildConfigJson(
        mode: String,
        listenAddr: String = "127.0.0.1:10808",
        tgProxyEnabled: Boolean = true,
        tgProxyAddr: String = "127.0.0.1:1080",
        strategyShareCode: String? = null,
        splitChunkLen: Int = 2,
        disallowedPackages: List<String> = ZeroDpiVpnService.DEFAULT_DISALLOWED_ANDROID_PACKAGES,
    ): String {
        val root = JSONObject()
        root.put("mode", mode)
        root.put("listen_addr", listenAddr)
        if (tgProxyEnabled) {
            root.put("tg_proxy_addr", tgProxyAddr)
        } else {
            root.put("tg_proxy_addr", JSONObject.NULL)
        }
        if (!strategyShareCode.isNullOrBlank()) {
            root.put("strategy_share_code", strategyShareCode.trim())
        } else {
            root.put("strategy_share_code", JSONObject.NULL)
        }
        root.put("split_chunk_len", splitChunkLen)
        root.put("disallowed_packages", JSONArray(disallowedPackages))
        return root.toString()
    }

    private inline fun invokeJson(call: () -> String): JSONObject {
        if (!isLoaded) {
            return JSONObject().put("ok", false).put("error", "libzerodpi_mobile.so is not loaded")
        }
        return try {
            JSONObject(call())
        } catch (t: Throwable) {
            JSONObject().put("ok", false).put("error", t.message ?: "native call failed")
        }
    }
}
