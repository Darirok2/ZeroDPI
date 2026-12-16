package com.zerodpi.mobile

import org.json.JSONArray
import org.json.JSONObject

data class MobileStats(
    val running: Boolean = false,
    val mode: String = "mode_a_standalone_proxy",
    val connectionsTotal: Long = 0L,
    val tgWsConnections: Long = 0L,
    val mtprotoTunneled: Long = 0L,
    val splitHellosSent: Long = 0L,
    val dohQueries: Long = 0L,
    val bytesTx: Long = 0L,
    val bytesRx: Long = 0L,
    val mtprotoLink: String? = null,
    val lastError: String? = null,
    val dc24Healthy: Boolean = false,
)

data class MobileDomainResult(
    val host: String,
    val passed: Boolean,
    val latencyMs: Long? = null,
    val diagStatus: String = "timeout",
    val tlsVersion: String? = null,
)

data class MobileDiagnostics(
    val ok: Boolean = false,
    val stats: MobileStats = MobileStats(),
    val logs: List<String> = emptyList(),
    val error: String? = null,
)

data class HubTopStrategy(
    val rank: Int,
    val name: String,
    val shortHash: String,
    val shareCode: String,
    val score: Double,
    val medianLatencyMs: Long,
    val reportCount: Int,
    val desyncKind: String,
    val splitChunkLen: Int,
    val fakeTtl: Int? = null,
    val branchPoliciesJson: String? = null,
)

data class MobileProbeCandidate(
    val id: String,
    val name: String,
    val splitChunkLen: Int,
    val fakeTtl: Int? = null,
    val desyncKind: String = "tls_record_split",
    val branchPoliciesJson: String? = null,
    val passed: Int = 0,
    val total: Int = 0,
    val successRatio: Double = 0.0,
    val avgLatencyMs: Long = 0L,
    val domainResults: List<MobileDomainResult> = emptyList(),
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
    val bestDomainResults: List<MobileDomainResult> = emptyList(),
    val generationsRun: Int = 1,
    val earlyStopped: Boolean = false,
    val totalEvaluated: Int = 0,
    val coevolvedPassed: Int = 0,
    val coevolvedSuperJson: String? = null,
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

    external fun nativeStartVpnTunJson(vpnService: Any, tunFd: Int, cfgJson: String): String

    external fun nativeStop(): String

    external fun nativeStatsJson(): String

    external fun nativeExportHappChainJson(cfgJson: String): String

    external fun nativeImportSyncBundleJson(bundleJson: String): String

    external fun nativeDefaultDisallowedPackagesJson(): String

    external fun nativeProbeCandidatesJson(mode: String): String

    external fun nativeAutoProbeJson(reqJson: String): String

    external fun nativeValidateVpnUriJson(uri: String): String

    external fun nativeParseSubscriptionBodyJson(body: String): String

    external fun nativeDiagnosticsJson(): String

    external fun nativeFetchHubTopJson(hubUrl: String): String

    fun version(): String =
        if (!isLoaded) "unavailable" else runCatching { nativeVersion() }.getOrDefault("unavailable")

    fun validateConfig(cfgJson: String): JSONObject =
        invokeJson { nativeValidateConfigJson(cfgJson) }

    fun validateVpnUri(uri: String): JSONObject =
        invokeJson { nativeValidateVpnUriJson(uri) }

    fun parseSubscriptionBodyJson(body: String): JSONObject =
        invokeJson { nativeParseSubscriptionBodyJson(body) }

    fun start(cfgJson: String): JSONObject =
        invokeJson { nativeStartJson(cfgJson) }

    fun startVpnTun(vpnService: Any, tunFd: Int, cfgJson: String): JSONObject =
        invokeJson { nativeStartVpnTunJson(vpnService, tunFd, cfgJson) }

    fun stop(): JSONObject =
        invokeJson { nativeStop() }

    private fun parseStatsFromObj(obj: JSONObject): MobileStats {
        val mtLink = if (obj.isNull("mtproto_link")) {
            null
        } else {
            obj.optString("mtproto_link", "").takeIf { it.isNotBlank() && it != "null" }
        }
        val lastErr = if (obj.isNull("last_error")) {
            null
        } else {
            obj.optString("last_error", "").takeIf { it.isNotBlank() && it != "null" }
        }
        return MobileStats(
            running = obj.optBoolean("running", false),
            mode = obj.optString("mode", "mode_a_standalone_proxy"),
            connectionsTotal = obj.optLong("connections_total", 0L),
            tgWsConnections = obj.optLong("tg_ws_connections", 0L),
            mtprotoTunneled = obj.optLong("mtproto_tunneled", 0L),
            splitHellosSent = obj.optLong("split_hellos_sent", 0L),
            dohQueries = obj.optLong("doh_queries", 0L),
            bytesTx = obj.optLong("bytes_tx", 0L),
            bytesRx = obj.optLong("bytes_rx", 0L),
            mtprotoLink = mtLink,
            lastError = lastErr,
            dc24Healthy = obj.optBoolean("dc24_healthy", false),
        )
    }

    fun stats(): MobileStats {
        val obj = invokeJson { nativeStatsJson() }
        if (!obj.optBoolean("ok", false)) {
            return MobileStats()
        }
        return parseStatsFromObj(obj)
    }

    fun diagnostics(): MobileDiagnostics {
        val obj = invokeJson { nativeDiagnosticsJson() }
        if (!obj.optBoolean("ok", false)) {
            return MobileDiagnostics(ok = false, error = obj.optString("error", "unavailable"))
        }
        val statsObj = obj.optJSONObject("stats") ?: JSONObject()
        if (!statsObj.has("mtproto_link") && obj.has("mtproto_link")) {
            statsObj.put("mtproto_link", obj.opt("mtproto_link"))
        }
        if (!statsObj.has("last_error") && obj.has("last_error")) {
            statsObj.put("last_error", obj.opt("last_error"))
        }
        if (!statsObj.has("dc24_healthy") && obj.has("dc24_healthy")) {
            statsObj.put("dc24_healthy", obj.opt("dc24_healthy"))
        }
        val logsArr = obj.optJSONArray("logs")
        val logs = buildList {
            if (logsArr != null) {
                for (i in 0 until logsArr.length()) {
                    val line = logsArr.optString(i, "")
                    if (line.isNotBlank()) add(line)
                }
            }
        }
        return MobileDiagnostics(
            ok = true,
            stats = parseStatsFromObj(statsObj),
            logs = logs,
        )
    }

    fun fetchHubTop(hubUrl: String = "https://zerodpi.space"): Pair<List<HubTopStrategy>, String?> {
        val obj = invokeJson { nativeFetchHubTopJson(hubUrl) }
        if (!obj.optBoolean("ok", false)) {
            return emptyList<HubTopStrategy>() to obj.optString("error", "Не удалось загрузить с Hub")
        }
        val arr = obj.optJSONArray("items") ?: return emptyList<HubTopStrategy>() to null
        val list = buildList {
            for (i in 0 until arr.length()) {
                val item = arr.optJSONObject(i) ?: continue
                val ttl = if (item.isNull("fake_ttl")) null else item.optInt("fake_ttl", 0).takeIf { it > 0 }
                val branchJson = if (item.isNull("branch_policies")) {
                    null
                } else {
                    item.optJSONObject("branch_policies")?.toString()
                }
                add(
                    HubTopStrategy(
                        rank = item.optInt("rank", i + 1),
                        name = item.optString("name", "Hub #${i + 1}"),
                        shortHash = item.optString("short_hash", ""),
                        shareCode = item.optString("share_code", ""),
                        score = item.optDouble("score", 0.0),
                        medianLatencyMs = item.optLong("median_latency_ms", 0L),
                        reportCount = item.optInt("report_count", 0),
                        desyncKind = item.optString("desync_kind", "tls_record_split"),
                        splitChunkLen = item.optInt("split_chunk_len", 2),
                        fakeTtl = ttl,
                        branchPoliciesJson = branchJson,
                    )
                )
            }
        }
        return list to null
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

    fun autoProbe(
        mode: String = "fast",
        seedShareCode: String? = null,
        seedBranchesJson: String? = null,
        customBypassDomains: List<String> = emptyList(),
    ): MobileProbeReport {
        val reqObj = JSONObject().put("mode", mode)
        if (!seedShareCode.isNullOrBlank()) {
            reqObj.put("seed_strategy_share_code", seedShareCode.trim())
        }
        if (!seedBranchesJson.isNullOrBlank()) {
            runCatching { JSONObject(seedBranchesJson) }.getOrNull()?.let {
                reqObj.put("seed_branches", it)
            }
        }
        val cleanedExtra = customBypassDomains.map { it.trim() }.filter { it.isNotEmpty() }
        if (cleanedExtra.isNotEmpty()) {
            reqObj.put("custom_bypass_domains", JSONArray(cleanedExtra))
        }
        val obj = invokeJson { nativeAutoProbeJson(reqObj.toString()) }
        if (!obj.optBoolean("ok", false)) {
            return MobileProbeReport(
                ok = false,
                mode = mode,
                targetsTested = 0,
                bestCandidateId = null,
                candidates = defaultFallbackCandidates(mode),
                telegramDcs = defaultFallbackDcs(),
                bestDomainResults = emptyList(),
                error = obj.optString("error", "Auto-probe unavailable"),
            )
        }
        val best = obj.optString("best_candidate_id", "").takeIf { it.isNotBlank() && it != "null" }
        val candidates = parseCandidateArray(obj.optJSONArray("candidates"))
        val dcs = parseDcArray(obj.optJSONArray("telegram_dcs"))
        val bestDomains = parseDomainResultArray(obj.optJSONArray("best_domain_results"))
        val superJson = if (obj.isNull("coevolved_super")) {
            null
        } else {
            obj.optJSONObject("coevolved_super")?.toString()
        }
        return MobileProbeReport(
            ok = true,
            mode = obj.optString("mode", mode),
            targetsTested = obj.optInt("targets_tested", 0),
            bestCandidateId = best,
            candidates = candidates,
            telegramDcs = dcs,
            bestDomainResults = bestDomains,
            generationsRun = obj.optInt("generations_run", 1).coerceAtLeast(1),
            earlyStopped = obj.optBoolean("early_stopped", false),
            totalEvaluated = obj.optInt("total_evaluated", candidates.size),
            coevolvedPassed = obj.optInt("coevolved_passed", 0),
            coevolvedSuperJson = superJson,
        )
    }

    fun buildConfigJson(
        mode: String,
        listenAddr: String = "127.0.0.1:10808",
        tgProxyEnabled: Boolean = true,
        tgProxyAddr: String = "127.0.0.1:14443",
        tgRelayUrl: String? = null,
        strategyShareCode: String? = null,
        splitChunkLen: Int = 2,
        fakeTtl: Int? = null,
        desyncKind: String? = null,
        branchPoliciesJson: String? = null,
        needsTunnel: List<String> = emptyList(),
        directDomains: List<String> = emptyList(),
        enableDoh: Boolean = true,
        personalVpnUri: String? = null,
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
        val cleanRelay = tgRelayUrl?.trim().orEmpty()
        if (cleanRelay.isNotEmpty()) {
            root.put("tg_relay_url", cleanRelay)
        } else {
            root.put("tg_relay_url", JSONObject.NULL)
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
        if (!desyncKind.isNullOrBlank()) {
            root.put("desync_kind", desyncKind.trim())
        } else {
            root.put("desync_kind", JSONObject.NULL)
        }
        val branchObj = branchPoliciesJson?.takeIf { it.isNotBlank() }?.let {
            runCatching { JSONObject(it) }.getOrNull()
        }
        if (branchObj != null) {
            root.put("branch_policies", branchObj)
        } else {
            root.put("branch_policies", JSONObject.NULL)
        }
        root.put("needs_tunnel", JSONArray(needsTunnel))
        root.put("direct_domains", JSONArray(directDomains))
        root.put("enable_doh", enableDoh)
        if (!personalVpnUri.isNullOrBlank()) {
            root.put("personal_vpn_uri", personalVpnUri.trim())
        } else {
            root.put("personal_vpn_uri", JSONObject.NULL)
        }
        root.put("disallowed_packages", JSONArray(disallowedPackages))
        return root.toString()
    }

    fun migrateLegacyProxyPort(configJson: String): String {
        val obj = runCatching { JSONObject(configJson) }.getOrNull() ?: return configJson
        if (obj.optString("tg_proxy_addr", "") == "127.0.0.1:1080") {
            obj.put("tg_proxy_addr", "127.0.0.1:14443")
            return obj.toString()
        }
        return configJson
    }

    private fun parseDomainResultArray(arr: JSONArray?): List<MobileDomainResult> {
        if (arr == null) return emptyList()
        return buildList {
            for (i in 0 until arr.length()) {
                val item = arr.optJSONObject(i) ?: continue
                val lat = if (item.isNull("latency_ms")) null else item.optLong("latency_ms", 0L).takeIf { it > 0L }
                val tlsVer = if (item.isNull("tls_version")) {
                    null
                } else {
                    item.optString("tls_version", "").takeIf { it.isNotBlank() && it != "null" }
                }
                add(
                    MobileDomainResult(
                        host = item.optString("host", ""),
                        passed = item.optBoolean("passed", false),
                        latencyMs = lat,
                        diagStatus = item.optString("diag_status", if (item.optBoolean("passed", false)) "ok" else "timeout"),
                        tlsVersion = tlsVer,
                    )
                )
            }
        }
    }

    private fun parseCandidateArray(arr: JSONArray?): List<MobileProbeCandidate> {
        if (arr == null) return emptyList()
        return buildList {
            for (i in 0 until arr.length()) {
                val item = arr.optJSONObject(i) ?: continue
                val rawTtl = if (item.isNull("fake_ttl")) null else item.optInt("fake_ttl", 0).takeIf { it > 0 }
                val branchesJson = if (item.isNull("branch_policies")) {
                    null
                } else {
                    item.optJSONObject("branch_policies")?.toString()
                }
                add(
                    MobileProbeCandidate(
                        id = item.optString("id", "cand-$i"),
                        name = item.optString("name", "Strategy"),
                        splitChunkLen = item.optInt("split_chunk_len", 2),
                        fakeTtl = rawTtl,
                        desyncKind = item.optString("desync_kind", "tls_record_split"),
                        branchPoliciesJson = branchesJson,
                        passed = item.optInt("passed", 0),
                        total = item.optInt("total", 0),
                        successRatio = item.optDouble("success_ratio", 0.0),
                        avgLatencyMs = item.optLong("avg_latency_ms", 0L),
                        domainResults = parseDomainResultArray(item.optJSONArray("domain_results")),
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
            MobileProbeCandidate("tcp-fake-head-ttl5", "TCP Fake-Head (ByeDPI -f2 TTL=5)", 2, 5, "tcp_fake_head"),
            MobileProbeCandidate("tcp-fake-head-ttl6", "TCP Fake-Head (TTL=6)", 2, 6, "tcp_fake_head"),
            MobileProbeCandidate("tcp-fake-head-ttl4", "TCP Fake-Head (TTL=4)", 2, 4, "tcp_fake_head"),
            MobileProbeCandidate("tcp-disorder-head-ttl5", "TCP Disorder-1 (ByeDPI -d1 TTL=5)", 1, 5, "tcp_disorder_head"),
            MobileProbeCandidate("tcp-fake-ttl5", "TCP Fake-SNI (TTL=5)", 0, 5, "tcp_fake_ttl"),
            MobileProbeCandidate("tcp-fake-ttl6", "TCP Fake-SNI (TTL=6)", 0, 6, "tcp_fake_ttl"),
            MobileProbeCandidate("oob-sni-1", "TCP OOB Split-1 (SNI+1)", 1, null, "oob_split"),
            MobileProbeCandidate("tls-rec-sni-1", "TLS Record 4-Frag (1+SNI)", 1, null, "tls_record_sni_one"),
        )
        if (mode == "full") {
            base.add(MobileProbeCandidate("tcp-fake-head-ttl3", "TCP Fake-Head (TTL=3)", 2, 3, "tcp_fake_head"))
            base.add(MobileProbeCandidate("tcp-disorder-head-ttl6", "TCP Disorder-1 (TTL=6)", 1, 6, "tcp_disorder_head"))
            base.add(MobileProbeCandidate("tcp-disorder-head-ttl4", "TCP Disorder-1 (TTL=4)", 1, 4, "tcp_disorder_head"))
            base.add(MobileProbeCandidate("tcp-fake-ttl4", "TCP Fake-SNI (TTL=4)", 0, 4, "tcp_fake_ttl"))
            base.add(MobileProbeCandidate("tlsrec-fake-ttl5", "TLSRec + Fake-SNI (TTL=5)", 1, 5, "tlsrec_fake_ttl"))
            base.add(MobileProbeCandidate("disoob-ttl1", "TCP DisOOB (TTL=1)", 1, 1, "disoob"))
            base.add(MobileProbeCandidate("oob-sni-4", "TCP OOB Split-4 (ByeDPI)", 4, null, "oob_split"))
            base.add(MobileProbeCandidate("direct-baseline", "Direct Baseline (No Split)", 0, null, "direct"))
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
