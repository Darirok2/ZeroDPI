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

data class MobileProbeCandidate(
    val id: String,
    val name: String,
    val splitChunkLen: Int,
    val fakeTtl: Int? = null,
    val passed: Int = 0,
    val total: Int = 0,
    val successRatio: Double = 0.0,
    val avgLatencyMs: Long = 0L,
)

data class TelegramDcStatus(
    val dc: Int,
    val host: String,
    val reachable: Boolean,
    val latencyMs: Long? = null,
)

data class MobileProbeReport(
    val ok: Boolean,
    val mode: String,
    val targetsTested: Int,
    val bestCandidateId: String?,
    val candidates: List<MobileProbeCandidate>,
    val telegramDcs: List<TelegramDcStatus>,
    val error: String? = null,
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

    external fun nativeProbeCandidatesJson(mode: String): String

    external fun nativeAutoProbeJson(reqJson: String): String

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

    fun probeCandidates(mode: String = "fast"): List<MobileProbeCandidate> {
        val obj = invokeJson { nativeProbeCandidatesJson(mode) }
        if (!obj.optBoolean("ok", false)) {
            return defaultFallbackCandidates(mode)
        }
        return parseCandidateArray(obj.optJSONArray("candidates"))
    }

    fun autoProbe(mode: String = "fast"): MobileProbeReport {
        val req = JSONObject().put("mode", mode).toString()
        val obj = invokeJson { nativeAutoProbeJson(req) }
        if (!obj.optBoolean("ok", false)) {
            return MobileProbeReport(
                ok = false,
                mode = mode,
                targetsTested = 0,
                bestCandidateId = null,
                candidates = defaultFallbackCandidates(mode),
                telegramDcs = defaultFallbackDcs(),
                error = obj.optString("error", "Auto-probe unavailable"),
            )
        }
        val best = obj.optString("best_candidate_id", "").takeIf { it.isNotBlank() && it != "null" }
        val candidates = parseCandidateArray(obj.optJSONArray("candidates"))
        val dcs = parseDcArray(obj.optJSONArray("telegram_dcs"))
        return MobileProbeReport(
            ok = true,
            mode = obj.optString("mode", mode),
            targetsTested = obj.optInt("targets_tested", 0),
            bestCandidateId = best,
            candidates = candidates,
            telegramDcs = dcs,
        )
    }

    fun buildConfigJson(
        mode: String,
        listenAddr: String = "127.0.0.1:10808",
        tgProxyEnabled: Boolean = true,
        tgProxyAddr: String = "127.0.0.1:1080",
        strategyShareCode: String? = null,
        splitChunkLen: Int = 2,
        fakeTtl: Int? = null,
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
        if (fakeTtl != null && fakeTtl > 0) {
            root.put("fake_ttl", fakeTtl)
        } else {
            root.put("fake_ttl", JSONObject.NULL)
        }
        root.put("disallowed_packages", JSONArray(disallowedPackages))
        return root.toString()
    }

    private fun parseCandidateArray(arr: JSONArray?): List<MobileProbeCandidate> {
        if (arr == null) return emptyList()
        return buildList {
            for (i in 0 until arr.length()) {
                val item = arr.optJSONObject(i) ?: continue
                val rawTtl = if (item.isNull("fake_ttl")) null else item.optInt("fake_ttl", 0).takeIf { it > 0 }
                add(
                    MobileProbeCandidate(
                        id = item.optString("id", "cand-$i"),
                        name = item.optString("name", "Strategy"),
                        splitChunkLen = item.optInt("split_chunk_len", 2),
                        fakeTtl = rawTtl,
                        passed = item.optInt("passed", 0),
                        total = item.optInt("total", 0),
                        successRatio = item.optDouble("success_ratio", 0.0),
                        avgLatencyMs = item.optLong("avg_latency_ms", 0L),
                    )
                )
            }
        }
    }

    private fun parseDcArray(arr: JSONArray?): List<TelegramDcStatus> {
        if (arr == null) return defaultFallbackDcs()
        return buildList {
            for (i in 0 until arr.length()) {
                val item = arr.optJSONObject(i) ?: continue
                val lat = if (item.isNull("latency_ms")) null else item.optLong("latency_ms", 0L).takeIf { it > 0L }
                add(
                    TelegramDcStatus(
                        dc = item.optInt("dc", i + 1),
                        host = item.optString("host", "kws${i + 1}.web.telegram.org:443"),
                        reachable = item.optBoolean("reachable", false),
                        latencyMs = lat,
                    )
                )
            }
        }
    }

    private fun defaultFallbackCandidates(mode: String): List<MobileProbeCandidate> {
        val base = mutableListOf(
            MobileProbeCandidate("tls-split2-autottl", "TLS Split-2 + AutoTTL", 2, 5),
            MobileProbeCandidate("tls-record-split", "TLS Record Split", 5, null),
            MobileProbeCandidate("multisplit-4", "MultiSplit-4", 4, null),
            MobileProbeCandidate("tls-split1-sni", "TLS Split-1 (SNI-Edge)", 1, null),
            MobileProbeCandidate("tls-split3-ttl6", "TLS Split-3 + TTL-6", 3, 6),
        )
        if (mode == "full") {
            base.add(MobileProbeCandidate("tls-split2-ttl4", "TLS Split-2 + TTL-4", 2, 4))
            base.add(MobileProbeCandidate("tls-split8-ttl8", "TLS Split-8 + TTL-8", 8, 8))
            base.add(MobileProbeCandidate("tls-split16-sni", "TLS Split-16 (SNI)", 16, null))
            base.add(MobileProbeCandidate("direct-baseline", "Direct Baseline (No Split)", 0, null))
        }
        return base
    }

    private fun defaultFallbackDcs(): List<TelegramDcStatus> = (1..5).map { dc ->
        TelegramDcStatus(dc = dc, host = "kws$dc.web.telegram.org:443", reachable = false, latencyMs = null)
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
