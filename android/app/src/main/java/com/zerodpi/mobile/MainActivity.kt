package com.zerodpi.mobile

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.MessageDigest
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Snackbar
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.ContextCompat
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.net.ssl.HttpsURLConnection

private const val DEFAULT_MTPROTO_LINK =
    "tg://proxy?server=127.0.0.1&port=14443&secret=dd7a65726f6470697467777370726f7879"

private val ANDROID_COUNTRY_META = listOf(
    Triple("PL", "🇵🇱 PL", listOf("польша", "poland", "warsaw")),
    Triple("CZ", "🇨🇿 CZ", listOf("чехия", "czech", "prague")),
    Triple("DE", "🇩🇪 DE", listOf("германия", "germany", "frankfurt")),
    Triple("NL", "🇳🇱 NL", listOf("нидерланд", "голландия", "netherlands", "amsterdam")),
    Triple("FI", "🇫🇮 FI", listOf("финляндия", "finland", "helsinki")),
    Triple("US", "🇺🇸 US", listOf("сша", "usa", "united states", "america")),
    Triple("GB", "🇬🇧 GB", listOf("британия", "великобритания", "london")),
    Triple("FR", "🇫🇷 FR", listOf("франция", "france", "paris")),
    Triple("TR", "🇹🇷 TR", listOf("турция", "turkey", "istanbul")),
    Triple("SE", "🇸🇪 SE", listOf("швеция", "sweden", "stockholm")),
    Triple("CH", "🇨🇭 CH", listOf("швейцария", "switzerland", "zurich")),
    Triple("AT", "🇦🇹 AT", listOf("австрия", "austria", "vienna")),
    Triple("EE", "🇪🇪 EE", listOf("эстония", "estonia")),
    Triple("LV", "🇱🇻 LV", listOf("латвия", "latvia")),
    Triple("LT", "🇱🇹 LT", listOf("литва", "lithuania")),
    Triple("KZ", "🇰🇿 KZ", listOf("казахстан", "kazakhstan")),
    Triple("JP", "🇯🇵 JP", listOf("япония", "japan")),
    Triple("SG", "🇸🇬 SG", listOf("сингапур", "singapore")),
    Triple("ES", "🇪🇸 ES", listOf("испания", "spain")),
    Triple("IT", "🇮🇹 IT", listOf("италия", "italy")),
    Triple("NO", "🇳🇴 NO", listOf("норвегия", "norway")),
    Triple("IE", "🇮🇪 IE", listOf("ирландия", "ireland")),
    Triple("UA", "🇺🇦 UA", listOf("украина", "ukraine")),
    Triple("AE", "🇦🇪 AE", listOf("оаэ", "uae", "dubai")),
    Triple("CA", "🇨🇦 CA", listOf("канада", "canada")),
)

private fun extractAndroidFlagIso(name: String): Pair<String, String>? {
    var i = 0
    while (i < name.length) {
        val cp1 = name.codePointAt(i)
        val c1 = Character.charCount(cp1)
        if (cp1 in 0x1F1E6..0x1F1FF && i + c1 < name.length) {
            val cp2 = name.codePointAt(i + c1)
            val c2 = Character.charCount(cp2)
            if (cp2 in 0x1F1E6..0x1F1FF) {
                val a = ('A'.code + (cp1 - 0x1F1E6)).toChar()
                val b = ('A'.code + (cp2 - 0x1F1E6)).toChar()
                val iso = "$a$b"
                val flag = name.substring(i, i + c1 + c2)
                return iso to "$flag $iso"
            }
        }
        i += c1
    }
    return null
}

private fun classifyAndroidNodeGroup(name: String): Pair<String, String>? {
    val low = name.lowercase()
    if (low.contains("авто") || low.contains("auto") || low.contains("турбо") || low.contains("turbo")) {
        return "auto" to "⚡ Авто"
    }
    extractAndroidFlagIso(name)?.let { (iso, flagLabel) ->
        val mapped = ANDROID_COUNTRY_META.firstOrNull { it.first == iso }
        return iso to (mapped?.second ?: flagLabel)
    }
    for ((iso, label, kws) in ANDROID_COUNTRY_META) {
        if (kws.any { low.contains(it) }) {
            return iso to label
        }
    }
    return null
}

private fun buildAndroidFilterChips(nodes: List<SubscriptionNodeItem>): List<Triple<String, String, Int>> {
    val counts = linkedMapOf<String, Pair<String, Int>>()
    for (n in nodes) {
        val g = classifyAndroidNodeGroup(n.name) ?: continue
        val prev = counts[g.first]
        counts[g.first] = g.second to ((prev?.second ?: 0) + 1)
    }
    val result = mutableListOf(Triple("", "Все", nodes.size))
    counts.remove("auto")?.let { result.add(Triple("auto", it.first, it.second)) }
    counts.entries
        .sortedByDescending { it.value.second }
        .take(7)
        .forEach { result.add(Triple(it.key, it.value.first, it.value.second)) }
    return result
}

private data class SubscriptionNodeItem(
    val name: String,
    val uri: String,
    val protocol: String,
    val summary: String,
    val host: String = "",
    val port: Int = 0,
)

private fun extractEndpointForPing(node: SubscriptionNodeItem): Pair<String, Int>? {
    val cleanHost = node.host.trim()
    if (cleanHost.isNotEmpty() && node.port in 1..65535) {
        return cleanHost to node.port
    }
    val uri = node.uri.trim()
    val schemeSep = uri.indexOf("://")
    if (schemeSep <= 0) return null
    val afterScheme = uri.substring(schemeSep + 3)
    val beforeFrag = afterScheme.substringBefore('#').substringBefore('?')
    val authority = beforeFrag.substringAfterLast('@').trimEnd('/')
    if (authority.isEmpty()) return null
    return if (authority.startsWith('[')) {
        val close = authority.indexOf(']')
        if (close <= 1) return null
        val h = authority.substring(1, close).trim()
        val pStr = authority.substring(close + 1).removePrefix(":").trim()
        val p = pStr.toIntOrNull() ?: return null
        if (h.isEmpty() || p !in 1..65535) null else (h to p)
    } else {
        val colon = authority.lastIndexOf(':')
        if (colon <= 0) return null
        val h = authority.substring(0, colon).trim()
        val p = authority.substring(colon + 1).trim().toIntOrNull() ?: return null
        if (h.isEmpty() || h.contains(':') || p !in 1..65535) null else (h to p)
    }
}

private suspend fun pingSubscriptionNodes(
    nodes: List<SubscriptionNodeItem>,
    onProgress: (Int, Int) -> Unit,
): Map<String, Int?> = withContext(Dispatchers.IO) {
    val nodeEndpoints = nodes.map { it.uri to extractEndpointForPing(it) }
    val uniqueEndpoints = nodeEndpoints.mapNotNull { it.second }.distinct()
    val totalUnique = uniqueEndpoints.size
    if (totalUnique == 0) {
        return@withContext nodes.associate { it.uri to null }
    }
    val endpointRtts = java.util.concurrent.ConcurrentHashMap<Pair<String, Int>, Int?>()
    val doneCount = java.util.concurrent.atomic.AtomicInteger(0)
    coroutineScope {
        uniqueEndpoints.chunked(24).forEach { batch ->
            batch.map { ep ->
                async {
                    val rtt: Int? = runCatching {
                        val resolved = InetAddress.getAllByName(ep.first)
                        val target = resolved.firstOrNull { isPublicIpAddress(it) } ?: return@runCatching null
                        val startNs = System.nanoTime()
                        Socket().use { sock ->
                            sock.connect(InetSocketAddress(target, ep.second), 2500)
                        }
                        val ms = ((System.nanoTime() - startNs) / 1_000_000L).toInt().coerceIn(1, 9999)
                        ms
                    }.getOrNull()
                    if (rtt != null) {
                        endpointRtts[ep] = rtt
                    }
                    val cur = doneCount.incrementAndGet()
                    withContext(Dispatchers.Main) {
                        onProgress(cur, totalUnique)
                    }
                }
            }.awaitAll()
        }
    }
    nodeEndpoints.associate { (uri, ep) ->
        uri to (ep?.let { endpointRtts[it] })
    }
}

private fun isPublicIpAddress(addr: InetAddress): Boolean {
    if (addr.isAnyLocalAddress ||
        addr.isLoopbackAddress ||
        addr.isLinkLocalAddress ||
        addr.isSiteLocalAddress ||
        addr.isMulticastAddress
    ) {
        return false
    }
    if (addr is Inet4Address) {
        val b = addr.address
        val o0 = b[0].toInt() and 0xFF
        val o1 = b[1].toInt() and 0xFF
        val o2 = b[2].toInt() and 0xFF
        if (o0 == 0 || o0 == 127 || o0 == 10 || o0 >= 224) return false
        if (o0 == 169 && o1 == 254) return false
        if (o0 == 172 && o1 in 16..31) return false
        if (o0 == 192 && o1 == 168) return false
        if (o0 == 100 && (o1 and 0xC0) == 64) return false
        if (o0 == 192 && o1 == 0 && o2 == 0) return false
        if (o0 == 198 && (o1 == 18 || o1 == 19)) return false
        return true
    }
    if (addr is Inet6Address) {
        val b = addr.address
        val b0 = b[0].toInt() and 0xFF
        if ((b0 and 0xFE) == 0xFC) return false
        val isV4Mapped = (0..9).all { b[it] == 0.toByte() } &&
            b[10] == 0xFF.toByte() &&
            b[11] == 0xFF.toByte()
        if (isV4Mapped) {
            val v4 = InetAddress.getByAddress(b.copyOfRange(12, 16))
            return isPublicIpAddress(v4)
        }
    }
    return true
}

private fun decodeProfileTitle(rawHeader: String?): String? {
    val clean = rawHeader?.trim()?.takeIf { it.isNotEmpty() } ?: return null
    if (clean.startsWith("base64:", ignoreCase = true)) {
        val payload = clean.substring(7).trim()
        val decoded = runCatching {
            String(Base64.decode(payload, Base64.DEFAULT), Charsets.UTF_8).trim()
        }.getOrNull()
        if (!decoded.isNullOrBlank()) return decoded
    }
    return clean
}

private fun computeStableAndroidHwid(context: Context): String {
    val rawId = runCatching {
        Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
    }.getOrNull().orEmpty().trim()
    val seed = if (rawId.isNotEmpty()) {
        rawId
    } else {
        "${Build.BRAND}:${Build.MODEL}:${Build.DEVICE}"
    }
    val digest = MessageDigest.getInstance("SHA-256")
        .digest("zerodpi-hwid-v1:$seed".toByteArray(Charsets.UTF_8))
    val sb = StringBuilder(24)
    for (i in 0 until 12) {
        sb.append(String.format("%02x", digest[i].toInt() and 0xff))
    }
    return sb.toString()
}

private fun fetchSubscriptionHttpsSsrfSafe(context: Context, rawUrl: String): Pair<String, String?> {
    var currentUrl = rawUrl.trim()
    val maxRedirects = 3
    val maxBodyBytes = 16 * 1024 * 1024
    val hwid = computeStableAndroidHwid(context)
    val deviceOsVer = Build.VERSION.RELEASE?.takeIf { it.isNotBlank() } ?: "14"
    val deviceModel = "${Build.MANUFACTURER} ${Build.MODEL}".trim().ifBlank { "Android Device" }.take(64)
    for (hop in 0..maxRedirects) {
        val parsed = URL(currentUrl)
        if (!parsed.protocol.equals("https", ignoreCase = true)) {
            throw IllegalArgumentException("Подписка должна использовать HTTPS")
        }
        val host = parsed.host.trim()
        if (host.isEmpty()) {
            throw IllegalArgumentException("Некорректный URL подписки")
        }
        val resolved = InetAddress.getAllByName(host)
        if (resolved.isEmpty() || resolved.any { !isPublicIpAddress(it) }) {
            throw SecurityException("Локальные и приватные адреса запрещены")
        }
        val conn = (parsed.openConnection() as HttpsURLConnection).apply {
            instanceFollowRedirects = false
            connectTimeout = 15_000
            readTimeout = 20_000
            requestMethod = "GET"
            setRequestProperty("User-Agent", "Happ/2.4.0")
            setRequestProperty("Accept", "text/plain, application/json, */*")
            setRequestProperty("x-hwid", hwid)
            setRequestProperty("x-device-os", "Android")
            setRequestProperty("x-ver-os", deviceOsVer)
            setRequestProperty("x-device-model", deviceModel)
        }
        try {
            val code = conn.responseCode
            if (code in 300..399) {
                val loc = conn.getHeaderField("Location")?.trim().orEmpty()
                if (loc.isEmpty() || hop == maxRedirects) {
                    throw IllegalStateException("Слишком много редиректов ($code)")
                }
                currentUrl = URL(parsed, loc).toString()
                continue
            }
            val hwidLimit = conn.getHeaderField("x-hwid-max-devices-reached")?.trim().orEmpty()
            if (hwidLimit.isNotEmpty() && !hwidLimit.equals("false", ignoreCase = true) && hwidLimit != "0") {
                throw IllegalStateException("Достигнут лимит устройств по подписке (HWID)")
            }
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code при загрузке подписки")
            }
            val declaredLen = conn.contentLengthLong
            if (declaredLen > maxBodyBytes) {
                throw IllegalStateException("Подписка превышает лимит 16 МБ")
            }
            val title = decodeProfileTitle(conn.getHeaderField("Profile-Title"))
            val body = conn.inputStream.use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(16384)
                var total = 0
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    total += n
                    if (total > maxBodyBytes) {
                        throw IllegalStateException("Подписка превышает лимит 16 МБ")
                    }
                    out.write(buf, 0, n)
                }
                out.toString(Charsets.UTF_8.name())
            }
            return body to title
        } finally {
            conn.disconnect()
        }
    }
    throw IllegalStateException("Превышен лимит редиректов подписки")
}

private object VpnSecretStore {
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEY_ALIAS = "zerodpi_vpn_uri_aes_v1"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val ENC_PREFIX = "enc1:"
    private const val KEY_VPN_URI = "personal_vpn_uri"
    private const val KEY_VPN_SUMMARY = "personal_vpn_summary"
    private const val KEY_SUB_URL = "personal_vpn_sub_url"
    private const val KEY_SUB_NODES = "personal_vpn_nodes_json"
    private const val KEY_SUB_NODE_NAME = "personal_vpn_node_name"

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val existing = ks.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        gen.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return gen.generateKey()
    }

    private fun encrypt(plain: String): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        val combined = ByteArray(iv.size + ciphertext.size)
        System.arraycopy(iv, 0, combined, 0, iv.size)
        System.arraycopy(ciphertext, 0, combined, iv.size, ciphertext.size)
        return ENC_PREFIX + Base64.encodeToString(combined, Base64.NO_WRAP)
    }

    private fun decrypt(encoded: String): String? {
        if (!encoded.startsWith(ENC_PREFIX)) return encoded
        val raw = runCatching { Base64.decode(encoded.removePrefix(ENC_PREFIX), Base64.NO_WRAP) }.getOrNull()
            ?: return null
        if (raw.size <= 12) return null
        val iv = raw.copyOfRange(0, 12)
        val ct = raw.copyOfRange(12, raw.size)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(128, iv))
        return String(cipher.doFinal(ct), Charsets.UTF_8)
    }

    private fun loadEncrypted(prefs: SharedPreferences, key: String): String {
        val stored = prefs.getString(key, "").orEmpty()
        if (stored.isBlank()) return ""
        if (!stored.startsWith(ENC_PREFIX)) {
            runCatching { encrypt(stored) }.getOrNull()?.let { enc ->
                prefs.edit().putString(key, enc).apply()
            }
            return stored
        }
        return runCatching { decrypt(stored) }.getOrNull().orEmpty()
    }

    fun loadUri(prefs: SharedPreferences): String = loadEncrypted(prefs, KEY_VPN_URI)

    fun loadSubUrl(prefs: SharedPreferences): String = loadEncrypted(prefs, KEY_SUB_URL)

    fun loadSubNodeName(prefs: SharedPreferences): String =
        prefs.getString(KEY_SUB_NODE_NAME, "").orEmpty()

    fun loadSubNodes(prefs: SharedPreferences): List<SubscriptionNodeItem> {
        val raw = prefs.getString(KEY_SUB_NODES, "").orEmpty()
        if (raw.isBlank()) return emptyList()
        return runCatching {
            val arr = JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    val uri = o.optString("uri", "").trim()
                    if (uri.isNotEmpty()) {
                        add(
                            SubscriptionNodeItem(
                                name = o.optString("name", "").ifBlank { "Node #${i + 1}" },
                                uri = uri,
                                protocol = o.optString("protocol", ""),
                                summary = o.optString("summary", ""),
                                host = o.optString("host", ""),
                                port = o.optInt("port", 0),
                            ),
                        )
                    }
                }
            }
        }.getOrDefault(emptyList())
    }

    fun save(prefs: SharedPreferences, uri: String, summary: String) {
        val valueToStore = runCatching { encrypt(uri) }.getOrElse { uri }
        prefs.edit()
            .putString(KEY_VPN_URI, valueToStore)
            .putString(KEY_VPN_SUMMARY, summary)
            .remove(KEY_SUB_URL)
            .remove(KEY_SUB_NODES)
            .remove(KEY_SUB_NODE_NAME)
            .apply()
    }

    fun saveSubscription(
        prefs: SharedPreferences,
        subUrl: String,
        nodeUri: String,
        summary: String,
        selectedNodeName: String,
        nodes: List<SubscriptionNodeItem>,
    ) {
        val encSub = runCatching { encrypt(subUrl) }.getOrElse { subUrl }
        val encNode = runCatching { encrypt(nodeUri) }.getOrElse { nodeUri }
        val arr = JSONArray()
        for (node in nodes) {
            arr.put(
                JSONObject()
                    .put("name", node.name)
                    .put("uri", node.uri)
                    .put("protocol", node.protocol)
                    .put("summary", node.summary)
                    .put("host", node.host)
                    .put("port", node.port),
            )
        }
        prefs.edit()
            .putString(KEY_SUB_URL, encSub)
            .putString(KEY_VPN_URI, encNode)
            .putString(KEY_VPN_SUMMARY, summary)
            .putString(KEY_SUB_NODE_NAME, selectedNodeName)
            .putString(KEY_SUB_NODES, arr.toString())
            .apply()
    }

    fun clear(prefs: SharedPreferences) {
        prefs.edit()
            .remove(KEY_VPN_URI)
            .remove(KEY_VPN_SUMMARY)
            .remove(KEY_SUB_URL)
            .remove(KEY_SUB_NODES)
            .remove(KEY_SUB_NODE_NAME)
            .apply()
    }
}

private enum class MainTab(val index: Int, val label: String) {
    DECK(0, "Пульт"),
    PROBE(1, "Подбор"),
    ROUTES(2, "Маршруты"),
    SYNC(3, "Синхр."),
}

private enum class UiCompatMode(
    val wireId: String,
    val shortLabel: String,
    val title: String,
    val subtitle: String,
) {
    MODE_A(
        wireId = "mode_a_standalone_proxy",
        shortLabel = "Mode A",
        title = "Mode A · Рядом с Happ",
        subtitle = "Локальный SOCKS5 + TLS Record Split + MTProto WS на 127.0.0.1:10808",
    ),
    MODE_B(
        wireId = "mode_b_unified_vpn",
        shortLabel = "Mode B VPN",
        title = "Mode B · Локальный VPN (TUN)",
        subtitle = "Системный перехват TCP/QUIC без root: ByeDPI fake-TTL + Telegram WS + обход для всех приложений",
    ),
    MODE_C(
        wireId = "mode_c_happ_chain",
        shortLabel = "Mode C Happ",
        title = "Mode C · Цепочка Happ",
        subtitle = "Экспорт маршрутов sing-box / Happ только для needs_tunnel",
    ),
}

private enum class ProbeDepth(val wireId: String, val label: String) {
    FAST("fast", "Быстрый"),
    FULL("full", "Полный"),
}

private data class ImportedSyncSummary(
    val strategyName: String,
    val shareCode: String?,
    val needsTunnel: List<String> = emptyList(),
    val needsTunnelCount: Int = needsTunnel.size,
    val splitChunkLen: Int? = null,
    val fakeTtl: Int? = null,
    val desyncKind: String? = null,
    val branchPoliciesJson: String? = null,
    val branchCount: Int = 0,
    val tgProxyEnabled: Boolean? = null,
    val formatLabel: String = "ZDPI-QR1",
)

private fun countConfiguredBranches(branchPoliciesJson: String?): Int {
    if (branchPoliciesJson.isNullOrBlank()) return 0
    val obj = runCatching { JSONObject(branchPoliciesJson) }.getOrNull() ?: return 0
    return listOf("google", "discord_cf", "general").count { key ->
        !obj.isNull(key) && obj.optJSONObject(key) != null
    }
}

private fun formatShortRuleTag(rule: JSONObject): String {
    val kind = rule.optString("desync_kind", "tls_record_split")
    val shortKind = when (kind) {
        "tcp_fake_head" -> "fh"
        "tcp_fake_ttl" -> "ft"
        "tcp_disorder_head" -> "dh"
        "tcp_disorder" -> "td"
        "tlsrec_fake_ttl" -> "tf"
        "tls_record_disorder" -> "rd"
        "disoob" -> "do"
        "oob_split" -> "ob"
        "tls_record_oob" -> "ro"
        "tls_record_sni_one" -> "r4"
        "tls_record_multi" -> "rm"
        "tls_record_split" -> "rs"
        "tcp_split" -> "sp"
        else -> kind
    }
    val split = rule.optInt("split_chunk_len", 0)
    val ttl = if (rule.isNull("fake_ttl")) 0 else rule.optInt("fake_ttl", 0)
    return buildString {
        append(shortKind)
        append(':')
        append(split)
        if (ttl > 0) {
            append("/ttl")
            append(ttl)
        }
    }
}

private fun formatBranchSummary(branchPoliciesJson: String?): String? {
    if (branchPoliciesJson.isNullOrBlank()) return null
    val obj = runCatching { JSONObject(branchPoliciesJson) }.getOrNull() ?: return null
    val parts = buildList {
        obj.optJSONObject("google")?.let { add("YT:${formatShortRuleTag(it)}") }
        obj.optJSONObject("discord_cf")?.let { add("DC:${formatShortRuleTag(it)}") }
        obj.optJSONObject("general")?.let { add("Общ:${formatShortRuleTag(it)}") }
    }
    return parts.takeIf { it.isNotEmpty() }?.joinToString(" · ")
}

private fun saveSelectedCandidate(prefs: SharedPreferences, cand: MobileProbeCandidate?) {
    val ed = prefs.edit()
    if (cand == null) {
        ed.remove("selected_candidate_id").remove("selected_candidate_json")
    } else {
        val obj = JSONObject()
            .put("id", cand.id)
            .put("name", cand.name)
            .put("split_chunk_len", cand.splitChunkLen)
            .put("desync_kind", cand.desyncKind)
        if (cand.fakeTtl != null && cand.fakeTtl > 0) {
            obj.put("fake_ttl", cand.fakeTtl)
        } else {
            obj.put("fake_ttl", JSONObject.NULL)
        }
        val branchObj = cand.branchPoliciesJson?.takeIf { it.isNotBlank() }?.let {
            runCatching { JSONObject(it) }.getOrNull()
        }
        if (branchObj != null) {
            obj.put("branch_policies", branchObj)
        } else {
            obj.put("branch_policies", JSONObject.NULL)
        }
        ed.putString("selected_candidate_id", cand.id)
            .putString("selected_candidate_json", obj.toString())
    }
    ed.apply()
}

private fun loadSelectedCandidate(prefs: SharedPreferences): MobileProbeCandidate? {
    val raw = prefs.getString("selected_candidate_json", null)?.takeIf { it.isNotBlank() } ?: return null
    val obj = runCatching { JSONObject(raw) }.getOrNull() ?: return null
    val id = obj.optString("id", "").takeIf { it.isNotBlank() } ?: return null
    val name = obj.optString("name", "").takeIf { it.isNotBlank() } ?: return null
    val ttl = if (obj.isNull("fake_ttl")) null else obj.optInt("fake_ttl", 0).takeIf { it > 0 }
    val branchesJson = if (obj.isNull("branch_policies")) null else obj.optJSONObject("branch_policies")?.toString()
    return MobileProbeCandidate(
        id = id,
        name = name,
        splitChunkLen = obj.optInt("split_chunk_len", 2),
        fakeTtl = ttl,
        desyncKind = obj.optString("desync_kind", "tls_record_split"),
        branchPoliciesJson = branchesJson,
    )
}

private fun saveProbeCandidates(prefs: SharedPreferences, list: List<MobileProbeCandidate>) {
    val arr = JSONArray()
    for (cand in list) {
        val obj = JSONObject()
            .put("id", cand.id)
            .put("name", cand.name)
            .put("split_chunk_len", cand.splitChunkLen)
            .put("desync_kind", cand.desyncKind)
            .put("passed", cand.passed)
            .put("total", cand.total)
            .put("success_ratio", cand.successRatio)
            .put("avg_latency_ms", cand.avgLatencyMs)
        if (cand.fakeTtl != null && cand.fakeTtl > 0) {
            obj.put("fake_ttl", cand.fakeTtl)
        } else {
            obj.put("fake_ttl", JSONObject.NULL)
        }
        val branchObj = cand.branchPoliciesJson?.takeIf { it.isNotBlank() }?.let {
            runCatching { JSONObject(it) }.getOrNull()
        }
        if (branchObj != null) {
            obj.put("branch_policies", branchObj)
        } else {
            obj.put("branch_policies", JSONObject.NULL)
        }
        arr.put(obj)
    }
    prefs.edit().putString("last_probe_candidates_json", arr.toString()).apply()
}

private fun loadProbeCandidates(prefs: SharedPreferences): List<MobileProbeCandidate> {
    val raw = prefs.getString("last_probe_candidates_json", null)?.takeIf { it.isNotBlank() }
        ?: return emptyList()
    val arr = runCatching { JSONArray(raw) }.getOrNull() ?: return emptyList()
    return buildList {
        for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i) ?: continue
            val id = obj.optString("id", "").takeIf { it.isNotBlank() } ?: continue
            val name = obj.optString("name", "").takeIf { it.isNotBlank() } ?: continue
            val ttl = if (obj.isNull("fake_ttl")) null else obj.optInt("fake_ttl", 0).takeIf { it > 0 }
            val branchesJson = if (obj.isNull("branch_policies")) null else obj.optJSONObject("branch_policies")?.toString()
            add(
                MobileProbeCandidate(
                    id = id,
                    name = name,
                    splitChunkLen = obj.optInt("split_chunk_len", 2),
                    fakeTtl = ttl,
                    desyncKind = obj.optString("desync_kind", "tls_record_split"),
                    branchPoliciesJson = branchesJson,
                    passed = obj.optInt("passed", 0),
                    total = obj.optInt("total", 0),
                    successRatio = obj.optDouble("success_ratio", 0.0),
                    avgLatencyMs = obj.optLong("avg_latency_ms", 0L),
                ),
            )
        }
    }
}

private fun loadStoredSync(prefs: SharedPreferences): ImportedSyncSummary? {
    val name = prefs.getString("imported_sync_name", null)?.takeIf { it.isNotBlank() } ?: return null
    val code = prefs.getString("imported_sync_code", null)?.takeIf { it.isNotBlank() }
    val needsTunnelJson = prefs.getString("imported_sync_needs_tunnel", "[]").orEmpty()
    val needsTunnel = runCatching {
        val arr = JSONArray(needsTunnelJson)
        buildList {
            for (i in 0 until arr.length()) {
                val host = arr.optString(i, "").trim()
                if (host.isNotEmpty()) add(host)
            }
        }
    }.getOrDefault(emptyList())
    val splitLen = if (prefs.contains("imported_sync_split_len")) {
        prefs.getInt("imported_sync_split_len", 0).takeIf { it >= 0 }
    } else {
        null
    }
    val fakeTtl = prefs.getInt("imported_sync_fake_ttl", 0).takeIf { it > 0 }
    val desyncKind = prefs.getString("imported_sync_desync_kind", null)?.takeIf { it.isNotBlank() }
    val branchPoliciesJson = prefs.getString("imported_sync_branch_policies", null)?.takeIf { it.isNotBlank() }
    val branchCount = prefs.getInt("imported_sync_branch_count", countConfiguredBranches(branchPoliciesJson))
    val format = prefs.getString("imported_sync_format", "ZDPI-QR1").orEmpty().ifBlank { "ZDPI-QR1" }
    return ImportedSyncSummary(
        strategyName = name,
        shareCode = code,
        needsTunnel = needsTunnel,
        needsTunnelCount = needsTunnel.size,
        splitChunkLen = splitLen,
        fakeTtl = fakeTtl,
        desyncKind = desyncKind,
        branchPoliciesJson = branchPoliciesJson,
        branchCount = branchCount,
        formatLabel = format,
    )
}

private fun saveStoredSync(prefs: SharedPreferences, summary: ImportedSyncSummary?) {
    val ed = prefs.edit()
    if (summary == null) {
        ed.remove("imported_sync_name")
            .remove("imported_sync_code")
            .remove("imported_sync_needs_tunnel")
            .remove("imported_sync_split_len")
            .remove("imported_sync_fake_ttl")
            .remove("imported_sync_desync_kind")
            .remove("imported_sync_branch_policies")
            .remove("imported_sync_branch_count")
            .remove("imported_sync_format")
    } else {
        ed.putString("imported_sync_name", summary.strategyName)
            .putString("imported_sync_code", summary.shareCode ?: "")
            .putString("imported_sync_needs_tunnel", JSONArray(summary.needsTunnel).toString())
            .putInt("imported_sync_split_len", summary.splitChunkLen ?: -1)
            .putInt("imported_sync_fake_ttl", summary.fakeTtl ?: 0)
            .putString("imported_sync_desync_kind", summary.desyncKind ?: "")
            .putString("imported_sync_branch_policies", summary.branchPoliciesJson ?: "")
            .putInt("imported_sync_branch_count", summary.branchCount)
            .putString("imported_sync_format", summary.formatLabel)
    }
    ed.apply()
}

private enum class DomainBucket(val label: String, val hint: String) {
    BYPASS("В обход", "Домен проверяется и идёт через DPI-обход"),
    DIRECT("Щит / Прямо", "Домен не режется и всегда идёт напрямую"),
    VPN("Через VPN", "Маршрут помечается как needs_tunnel (личный VPN)"),
}

private data class InstalledAppItem(
    val label: String,
    val packageName: String,
)

private fun detectNetworkKey(context: Context): String {
    return runCatching {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return@runCatching "NET"
        val net = cm.activeNetwork ?: return@runCatching "NET"
        val caps = cm.getNetworkCapabilities(net) ?: return@runCatching "NET"
        when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "WIFI"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "MOBILE"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ETH"
            else -> "NET"
        }
    }.getOrDefault("NET")
}

private fun normalizeDomainEntry(raw: String): String {
    return raw.trim()
        .removePrefix("https://")
        .removePrefix("http://")
        .substringBefore('/')
        .substringBefore('?')
        .trim()
        .lowercase()
}

private fun loadStringListPref(prefs: SharedPreferences, key: String, fallback: List<String> = emptyList()): List<String> {
    val raw = prefs.getString(key, null) ?: return fallback
    return runCatching {
        val arr = JSONArray(raw)
        buildList {
            for (i in 0 until arr.length()) {
                val item = arr.optString(i, "").trim()
                if (item.isNotEmpty()) add(item)
            }
        }
    }.getOrDefault(fallback)
}

private fun saveStringListPref(prefs: SharedPreferences, key: String, list: List<String>) {
    prefs.edit().putString(key, JSONArray(list).toString()).apply()
}

private fun candidateToJson(cand: MobileProbeCandidate): JSONObject {
    val obj = JSONObject()
        .put("id", cand.id)
        .put("name", cand.name)
        .put("split_chunk_len", cand.splitChunkLen)
        .put("desync_kind", cand.desyncKind)
    if (cand.fakeTtl != null && cand.fakeTtl > 0) {
        obj.put("fake_ttl", cand.fakeTtl)
    } else {
        obj.put("fake_ttl", JSONObject.NULL)
    }
    val branchObj = cand.branchPoliciesJson?.takeIf { it.isNotBlank() }?.let {
        runCatching { JSONObject(it) }.getOrNull()
    }
    if (branchObj != null) {
        obj.put("branch_policies", branchObj)
    } else {
        obj.put("branch_policies", JSONObject.NULL)
    }
    return obj
}

private fun candidateFromJson(raw: String?): MobileProbeCandidate? {
    if (raw.isNullOrBlank()) return null
    val obj = runCatching { JSONObject(raw) }.getOrNull() ?: return null
    val id = obj.optString("id", "").takeIf { it.isNotBlank() } ?: return null
    val name = obj.optString("name", "").takeIf { it.isNotBlank() } ?: return null
    val ttl = if (obj.isNull("fake_ttl")) null else obj.optInt("fake_ttl", 0).takeIf { it > 0 }
    val branchesJson = if (obj.isNull("branch_policies")) null else obj.optJSONObject("branch_policies")?.toString()
    return MobileProbeCandidate(
        id = id,
        name = name,
        splitChunkLen = obj.optInt("split_chunk_len", 2),
        fakeTtl = ttl,
        desyncKind = obj.optString("desync_kind", "tls_record_split"),
        branchPoliciesJson = branchesJson,
    )
}

private fun saveNetworkProfile(prefs: SharedPreferences, netKey: String, cand: MobileProbeCandidate?) {
    if (cand == null) return
    prefs.edit().putString("net_profile_$netKey", candidateToJson(cand).toString()).apply()
}

private fun loadNetworkProfile(prefs: SharedPreferences, netKey: String): MobileProbeCandidate? {
    return candidateFromJson(prefs.getString("net_profile_$netKey", null))
}

private fun saveRollbackSnapshot(
    prefs: SharedPreferences,
    cand: MobileProbeCandidate?,
    sync: ImportedSyncSummary?,
) {
    val obj = JSONObject()
    if (cand != null) {
        obj.put("cand", candidateToJson(cand))
    }
    if (sync != null) {
        obj.put(
            "sync",
            JSONObject()
                .put("strategyName", sync.strategyName)
                .put("shareCode", sync.shareCode ?: "")
                .put("needsTunnel", JSONArray(sync.needsTunnel))
                .put("splitChunkLen", sync.splitChunkLen ?: -1)
                .put("fakeTtl", sync.fakeTtl ?: 0)
                .put("desyncKind", sync.desyncKind ?: "")
                .put("branchPoliciesJson", sync.branchPoliciesJson ?: "")
                .put("branchCount", sync.branchCount)
                .put("formatLabel", sync.formatLabel),
        )
    }
    prefs.edit().putString("rollback_snapshot_json", obj.toString()).apply()
}

private fun hasRollbackSnapshot(prefs: SharedPreferences): Boolean {
    return !prefs.getString("rollback_snapshot_json", null).isNullOrBlank()
}

private fun restoreRollbackSnapshot(prefs: SharedPreferences): Pair<MobileProbeCandidate?, ImportedSyncSummary?>? {
    val raw = prefs.getString("rollback_snapshot_json", null)?.takeIf { it.isNotBlank() } ?: return null
    val obj = runCatching { JSONObject(raw) }.getOrNull() ?: return null
    val cand = if (obj.has("cand") && !obj.isNull("cand")) {
        candidateFromJson(obj.optJSONObject("cand")?.toString())
    } else {
        null
    }
    val sync = if (obj.has("sync") && !obj.isNull("sync")) {
        obj.optJSONObject("sync")?.let { s ->
            val name = s.optString("strategyName", "").takeIf { it.isNotBlank() } ?: return@let null
            val tunnelArr = s.optJSONArray("needsTunnel")
            val needsTunnel = buildList {
                if (tunnelArr != null) {
                    for (i in 0 until tunnelArr.length()) {
                        val h = tunnelArr.optString(i, "").trim()
                        if (h.isNotEmpty()) add(h)
                    }
                }
            }
            val splitLen = s.optInt("splitChunkLen", -1).takeIf { it >= 0 }
            val fakeTtl = s.optInt("fakeTtl", 0).takeIf { it > 0 }
            val branchJson = s.optString("branchPoliciesJson", "").takeIf { it.isNotBlank() }
            ImportedSyncSummary(
                strategyName = name,
                shareCode = s.optString("shareCode", "").takeIf { it.isNotBlank() },
                needsTunnel = needsTunnel,
                needsTunnelCount = needsTunnel.size,
                splitChunkLen = splitLen,
                fakeTtl = fakeTtl,
                desyncKind = s.optString("desyncKind", "").takeIf { it.isNotBlank() },
                branchPoliciesJson = branchJson,
                branchCount = s.optInt("branchCount", countConfiguredBranches(branchJson)),
                tgProxyEnabled = null,
                formatLabel = s.optString("formatLabel", "ZDPI-QR1").ifBlank { "ZDPI-QR1" },
            )
        }
    } else {
        null
    }
    prefs.edit().remove("rollback_snapshot_json").apply()
    return cand to sync
}

private fun diagStatusLabelAndTone(dom: MobileDomainResult): Pair<String, ChipTone> {
    if (dom.passed) {
        val tls = dom.tlsVersion?.replace("TLSv", "TLS ")?.let { " · $it" }.orEmpty()
        return "OK$tls · ${dom.latencyMs ?: 0}ms" to ChipTone.OK
    }
    return when (dom.diagStatus) {
        "freeze_16kb" -> "Зависает 16КБ" to ChipTone.WARN
        "tls_fail" -> "Сбой TLS" to ChipTone.BAD
        "http_error" -> "HTTP ошибка" to ChipTone.WARN
        else -> "Таймаут" to ChipTone.BAD
    }
}

private fun loadInstalledApps(context: Context): List<InstalledAppItem> {
    return runCatching {
        val pm = context.packageManager
        val selfPkg = context.packageName
        @Suppress("DEPRECATION")
        val apps = pm.getInstalledApplications(PackageManager.GET_META_DATA)
        apps.mapNotNull { info ->
            if (info.packageName == selfPkg) return@mapNotNull null
            val hasLaunch = pm.getLaunchIntentForPackage(info.packageName) != null
            if (!hasLaunch) return@mapNotNull null
            val label = runCatching { pm.getApplicationLabel(info).toString().trim() }
                .getOrDefault(info.packageName)
                .ifBlank { info.packageName }
            InstalledAppItem(label = label, packageName = info.packageName)
        }.sortedBy { it.label.lowercase() }
    }.getOrDefault(emptyList())
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(android.graphics.Color.parseColor("#0B0F17")),
            navigationBarStyle = SystemBarStyle.dark(android.graphics.Color.parseColor("#131A26")),
        )
        setContent {
            MaterialTheme(colorScheme = ZeroDpiColorScheme) {
                ZeroDpiMobileApp()
            }
        }
    }
}

@Composable
private fun ZeroDpiMobileApp() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val prefs = remember { context.getSharedPreferences("zerodpi_prefs", Context.MODE_PRIVATE) }
    val snackbarHostState = remember { SnackbarHostState() }

    var currentTabName by rememberSaveable { mutableStateOf(MainTab.DECK.name) }
    val currentTab = MainTab.entries.firstOrNull { it.name == currentTabName } ?: MainTab.DECK

    var selectedMode by remember {
        val raw = prefs.getString("selected_mode", UiCompatMode.MODE_A.wireId)
        val restored = when (raw) {
            UiCompatMode.MODE_B.wireId -> UiCompatMode.MODE_B
            UiCompatMode.MODE_C.wireId -> UiCompatMode.MODE_C
            else -> UiCompatMode.MODE_A
        }
        mutableStateOf(restored)
    }
    var tgProxyEnabled by remember { mutableStateOf(prefs.getBoolean("tg_proxy_enabled", true)) }
    var tgRelayUrlInput by remember { mutableStateOf(prefs.getString("tg_relay_url", "").orEmpty()) }
    var savedTgRelayUrl by remember { mutableStateOf(prefs.getString("tg_relay_url", "").orEmpty()) }

    var probeDepth by remember { mutableStateOf(ProbeDepth.FAST) }
    var probing by remember { mutableStateOf(false) }
    var candidates by remember { mutableStateOf<List<MobileProbeCandidate>>(emptyList()) }
    var selectedCandidate by remember { mutableStateOf<MobileProbeCandidate?>(null) }
    var lastProbeReport by remember { mutableStateOf<MobileProbeReport?>(null) }
    var telegramDcs by remember {
        mutableStateOf((1..5).map { TelegramDcStatus(it, "kws$it.web.telegram.org:443", false, null) })
    }

    var vpnUriInput by remember { mutableStateOf("") }
    var savedVpnUri by remember { mutableStateOf(VpnSecretStore.loadUri(prefs)) }
    var savedVpnSummary by remember { mutableStateOf(prefs.getString("personal_vpn_summary", "").orEmpty()) }
    var savedSubUrl by remember { mutableStateOf(VpnSecretStore.loadSubUrl(prefs)) }
    var subNodes by remember { mutableStateOf(VpnSecretStore.loadSubNodes(prefs)) }
    var selectedSubNodeName by remember { mutableStateOf(VpnSecretStore.loadSubNodeName(prefs)) }
    var subLoading by remember { mutableStateOf(false) }
    var subPings by remember { mutableStateOf<Map<String, Int?>>(emptyMap()) }
    var subPinging by remember { mutableStateOf(false) }
    var subPingProgress by remember { mutableStateOf("") }
    var sortSubByPing by remember { mutableStateOf(false) }
    var showVpnPickerSheet by remember { mutableStateOf(false) }
    var showVpnKeyEditor by remember { mutableStateOf(false) }
    var selectedSubGroup by remember { mutableStateOf("") }

    var syncInput by remember { mutableStateOf("") }
    var importedSync by remember { mutableStateOf(loadStoredSync(prefs)) }
    var happExportPreview by remember { mutableStateOf("") }
    var showExclusions by remember { mutableStateOf(false) }

    var stats by remember { mutableStateOf(MobileStats()) }
    var coreVersion by remember { mutableStateOf("1.0.1") }
    var statusMessage by remember { mutableStateOf("Инициализация ядра...") }

    var enableDoh by remember { mutableStateOf(prefs.getBoolean("enable_doh", true)) }
    val networkKey = remember { detectNetworkKey(context) }
    var canRollback by remember { mutableStateOf(hasRollbackSnapshot(prefs)) }

    var customBypassDomains by remember { mutableStateOf(loadStringListPref(prefs, "custom_bypass_domains")) }
    var directDomains by remember { mutableStateOf(loadStringListPref(prefs, "direct_domains")) }
    var customVpnDomains by remember { mutableStateOf(loadStringListPref(prefs, "custom_vpn_domains")) }

    var disallowedPackages by remember {
        mutableStateOf(
            loadStringListPref(
                prefs,
                "disallowed_packages",
                ZeroDpiVpnService.DEFAULT_DISALLOWED_ANDROID_PACKAGES,
            ),
        )
    }
    var installedApps by remember { mutableStateOf<List<InstalledAppItem>>(emptyList()) }
    var appsLoading by remember { mutableStateOf(false) }
    var appSearchQuery by remember { mutableStateOf("") }

    var hubTopList by remember { mutableStateOf<List<HubTopStrategy>>(emptyList()) }
    var hubLoading by remember { mutableStateOf(false) }
    var hubError by remember { mutableStateOf<String?>(null) }

    var showDiagnostics by remember { mutableStateOf(false) }
    var diagnostics by remember { mutableStateOf(MobileDiagnostics()) }

    fun snapshotForRollback() {
        if (selectedCandidate != null || importedSync != null) {
            saveRollbackSnapshot(prefs, selectedCandidate, importedSync)
            canRollback = true
        }
    }

    fun applyCandidateStrategy(cand: MobileProbeCandidate) {
        snapshotForRollback()
        selectedCandidate = cand
        saveSelectedCandidate(prefs, cand)
        saveNetworkProfile(prefs, networkKey, cand)
        importedSync = null
        saveStoredSync(prefs, null)
    }

    fun notify(msg: String) {
        statusMessage = msg
        scope.launch {
            snackbarHostState.currentSnackbarData?.dismiss()
            snackbarHostState.showSnackbar(msg)
        }
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { granted ->
        if (granted) {
            if (stats.running) {
                val refreshIntent = Intent(context, ZeroDpiProxyService::class.java).apply {
                    action = ZeroDpiProxyService.ACTION_REFRESH_NOTIFICATION
                }
                runCatching { context.startForegroundService(refreshIntent) }
            }
        } else {
            notify("Уведомление сервиса отключено: Android/HyperOS может остановить прокси в фоне")
        }
    }

    fun ensureNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val status = ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS)
            if (status != PackageManager.PERMISSION_GRANTED) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    fun importSyncCode(raw: String) {
        val trimmed = raw.trim()
        scope.launch {
            val res = withContext(Dispatchers.IO) { NativeBridge.importSyncBundle(trimmed) }
            if (res.optBoolean("ok", false)) {
                val bundle = res.optJSONObject("bundle")
                val code = bundle?.optString("strategy_share_code", "")
                    ?.takeIf { it.isNotBlank() && it != "null" }
                val name = bundle?.optString("strategy_name", "")
                    ?.takeIf { it.isNotBlank() && it != "null" }
                    ?: "Synced Profile"
                val splitLen = if (bundle != null && !bundle.isNull("split_chunk_len")) {
                    bundle.optInt("split_chunk_len", 2)
                } else {
                    null
                }
                val fakeTtl = if (bundle != null && !bundle.isNull("fake_ttl")) {
                    bundle.optInt("fake_ttl", 0).takeIf { it > 0 }
                } else {
                    null
                }
                val desyncKind = bundle?.optString("desync_kind", "")
                    ?.takeIf { it.isNotBlank() && it != "null" }
                val branchObj = if (bundle != null && !bundle.isNull("branch_policies")) {
                    bundle.optJSONObject("branch_policies")
                } else {
                    null
                }
                val branchPoliciesJson = branchObj?.toString()
                val branchCount = countConfiguredBranches(branchPoliciesJson)
                val tunnelArr = bundle?.optJSONArray("needs_tunnel")
                    ?: bundle?.optJSONArray("custom_targets")
                val needsTunnel = buildList {
                    if (tunnelArr != null) {
                        for (i in 0 until tunnelArr.length()) {
                            val host = tunnelArr.optString(i, "").trim()
                            if (host.isNotEmpty()) add(host)
                        }
                    }
                }
                val tgObj = bundle?.optJSONObject("tg_proxy")
                val tgEnabledFromBundle = if (tgObj != null && tgObj.has("enabled")) {
                    tgObj.optBoolean("enabled", true)
                } else {
                    null
                }
                if (tgEnabledFromBundle != null) {
                    tgProxyEnabled = tgEnabledFromBundle
                    prefs.edit().putBoolean("tg_proxy_enabled", tgEnabledFromBundle).apply()
                }
                val relayFromBundle = tgObj?.optString("relay_url", "")
                    ?.trim()
                    ?.takeIf { it.startsWith("wss://") }
                if (relayFromBundle != null) {
                    savedTgRelayUrl = relayFromBundle
                    tgRelayUrlInput = relayFromBundle
                    prefs.edit().putString("tg_relay_url", relayFromBundle).apply()
                }
                val fmtLabel = when {
                    trimmed.startsWith("zdpi-qr1:") -> "ZDPI-QR1"
                    trimmed.startsWith("zdpi-sync1:") -> "ZDPI-SYNC1"
                    else -> "ZDPI1"
                }
                val summary = ImportedSyncSummary(
                    strategyName = name,
                    shareCode = code,
                    needsTunnel = needsTunnel,
                    needsTunnelCount = needsTunnel.size,
                    splitChunkLen = splitLen,
                    fakeTtl = fakeTtl,
                    desyncKind = desyncKind,
                    branchPoliciesJson = branchPoliciesJson,
                    branchCount = branchCount,
                    tgProxyEnabled = tgEnabledFromBundle,
                    formatLabel = fmtLabel,
                )
                snapshotForRollback()
                importedSync = summary
                saveStoredSync(prefs, summary)
                notify("Профиль проверен и применён: $name")
            } else {
                notify("Ошибка импорта: ${res.optString("error")}")
            }
        }
    }

    val qrScannerLauncher = rememberLauncherForActivityResult(
        contract = ScanContract(),
    ) { result ->
        val scanned = result.contents?.trim().orEmpty()
        if (scanned.isNotBlank()) {
            syncInput = scanned
            importSyncCode(scanned)
        } else {
            notify("Сканирование QR отменено")
        }
    }

    fun launchQrScanner() {
        val options = ScanOptions()
            .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
            .setBeepEnabled(false)
            .setOrientationLocked(false)
            .setPrompt("Наведите камеру на QR ZeroDPI Desktop")
        qrScannerLauncher.launch(options)
    }

    LaunchedEffect(Unit) {
        ensureNotificationPermission()
        val ver = withContext(Dispatchers.IO) { NativeBridge.version() }
        val (initialCands, allCands, initialStats) = withContext(Dispatchers.IO) {
            Triple(
                NativeBridge.probeCandidates(ProbeDepth.FAST.wireId),
                NativeBridge.probeCandidates(ProbeDepth.FULL.wireId),
                NativeBridge.stats(),
            )
        }
        coreVersion = ver
        val persistedCands = loadProbeCandidates(prefs)
        val baseCands = if (persistedCands.isNotEmpty()) persistedCands else initialCands
        val restoredCand = loadSelectedCandidate(prefs) ?: loadNetworkProfile(prefs, networkKey)
        candidates = if (restoredCand != null && baseCands.none { it.id == restoredCand.id }) {
            listOf(restoredCand) + baseCands
        } else {
            baseCands
        }
        val savedCandId = prefs.getString("selected_candidate_id", null)
        selectedCandidate = restoredCand
            ?: allCands.firstOrNull { it.id == savedCandId }
            ?: baseCands.firstOrNull { it.id == savedCandId }
            ?: baseCands.firstOrNull()
        stats = initialStats
        statusMessage = if (initialStats.running) {
            "Ядро v$ver активно · $networkKey"
        } else {
            "Ядро v$ver готово · $networkKey"
        }
        while (true) {
            delay(1000L)
            stats = withContext(Dispatchers.IO) { NativeBridge.stats() }
            if (showDiagnostics) {
                diagnostics = withContext(Dispatchers.IO) { NativeBridge.diagnostics() }
            }
        }
    }

    LaunchedEffect(showDiagnostics) {
        if (showDiagnostics) {
            diagnostics = withContext(Dispatchers.IO) { NativeBridge.diagnostics() }
        }
    }

    fun buildCurrentConfigJson(): String = NativeBridge.buildConfigJson(
        mode = selectedMode.wireId,
        tgProxyEnabled = tgProxyEnabled,
        tgRelayUrl = savedTgRelayUrl.ifBlank { null },
        strategyShareCode = importedSync?.shareCode,
        splitChunkLen = importedSync?.splitChunkLen ?: selectedCandidate?.splitChunkLen ?: 2,
        fakeTtl = importedSync?.fakeTtl ?: selectedCandidate?.fakeTtl,
        desyncKind = if (importedSync != null) importedSync?.desyncKind else selectedCandidate?.desyncKind,
        branchPoliciesJson = if (importedSync != null) {
            importedSync?.branchPoliciesJson
        } else {
            selectedCandidate?.branchPoliciesJson
        },
        needsTunnel = (importedSync?.needsTunnel.orEmpty() + customVpnDomains).distinct(),
        directDomains = directDomains,
        enableDoh = enableDoh,
        personalVpnUri = savedVpnUri.ifBlank { null },
        disallowedPackages = disallowedPackages,
    )

    var pendingVpnConfig by remember { mutableStateOf<String?>(null) }
    var pendingVpnCallback by remember { mutableStateOf<((Boolean) -> Unit)?>(null) }

    fun launchVpnServiceModeB(cfg: String, onComplete: ((Boolean) -> Unit)? = null) {
        scope.launch {
            val wasNonVpn = stats.running && stats.mode != UiCompatMode.MODE_B.wireId
            if (wasNonVpn) {
                val stopProxyIntent = Intent(context, ZeroDpiProxyService::class.java).apply {
                    action = ZeroDpiProxyService.ACTION_STOP
                }
                runCatching { context.startService(stopProxyIntent) }
                withContext(Dispatchers.IO) {
                    delay(150L)
                    NativeBridge.stop()
                }
            }
            val vpnIntent = Intent(context, ZeroDpiVpnService::class.java).apply {
                action = ZeroDpiVpnService.ACTION_START
                putExtra(ZeroDpiVpnService.EXTRA_CONFIG_JSON, cfg)
            }
            context.startForegroundService(vpnIntent)
            var updated = withContext(Dispatchers.IO) { NativeBridge.stats() }
            repeat(16) {
                if (updated.running && updated.mode == UiCompatMode.MODE_B.wireId) return@repeat
                delay(250L)
                updated = withContext(Dispatchers.IO) { NativeBridge.stats() }
            }
            stats = updated
            if (updated.running) {
                notify("Запущено (Mode B VPN · TUN)")
            } else {
                notify("Не удалось запустить Mode B VPN")
            }
            onComplete?.invoke(updated.running)
        }
    }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        val cfg = pendingVpnConfig
        val cb = pendingVpnCallback
        pendingVpnConfig = null
        pendingVpnCallback = null
        if (result.resultCode == Activity.RESULT_OK && cfg != null) {
            launchVpnServiceModeB(cfg, cb)
        } else {
            notify("Разрешение VPN отклонено")
            cb?.invoke(false)
        }
    }

    fun startBypass(onComplete: ((Boolean) -> Unit)? = null) {
        ensureNotificationPermission()
        val cfg = buildCurrentConfigJson()
        if (selectedMode == UiCompatMode.MODE_B) {
            val prep = runCatching { VpnService.prepare(context) }.getOrNull()
            if (prep != null) {
                pendingVpnConfig = cfg
                pendingVpnCallback = onComplete
                vpnPermissionLauncher.launch(prep)
                return
            }
            launchVpnServiceModeB(cfg, onComplete)
            return
        }
        scope.launch {
            val stopVpnIntent = Intent(context, ZeroDpiVpnService::class.java).apply {
                action = ZeroDpiVpnService.ACTION_STOP
                putExtra(ZeroDpiVpnService.EXTRA_STOP_NATIVE, false)
            }
            runCatching { context.startService(stopVpnIntent) }
            val res = withContext(Dispatchers.IO) { NativeBridge.start(cfg) }
            val updatedStats = withContext(Dispatchers.IO) { NativeBridge.stats() }
            stats = updatedStats
            val ok = res.optBoolean("ok", false)
            if (ok) {
                val proxyIntent = Intent(context, ZeroDpiProxyService::class.java).apply {
                    action = ZeroDpiProxyService.ACTION_START
                    putExtra(ZeroDpiProxyService.EXTRA_CONFIG_JSON, cfg)
                    putExtra(ZeroDpiProxyService.EXTRA_ALREADY_STARTED, true)
                }
                context.startForegroundService(proxyIntent)
                notify("Запущено (${selectedMode.shortLabel}) на ${res.optString("listen_addr")}")
            } else {
                notify("Ошибка запуска: ${res.optString("error")}")
            }
            onComplete?.invoke(ok)
        }
    }

    fun stopBypass() {
        val stopProxyIntent = Intent(context, ZeroDpiProxyService::class.java).apply {
            action = ZeroDpiProxyService.ACTION_STOP
        }
        runCatching { context.startService(stopProxyIntent) }
        val stopVpnIntent = Intent(context, ZeroDpiVpnService::class.java).apply {
            action = ZeroDpiVpnService.ACTION_STOP
            putExtra(ZeroDpiVpnService.EXTRA_STOP_NATIVE, false)
        }
        runCatching { context.startService(stopVpnIntent) }
        scope.launch {
            withContext(Dispatchers.IO) { NativeBridge.stop() }
            stats = withContext(Dispatchers.IO) { NativeBridge.stats() }
            notify("Обход остановлен")
        }
    }

    fun launchAutoProbe() {
        if (probing) return
        probing = true
        statusMessage = "Эволюционный подбор стратегий (${probeDepth.label})..."
        val seedShare = importedSync?.shareCode
        val seedBranches = importedSync?.branchPoliciesJson
        val extraBypass = customBypassDomains
        scope.launch {
            val report = withContext(Dispatchers.IO) {
                NativeBridge.autoProbe(
                    mode = probeDepth.wireId,
                    seedShareCode = seedShare,
                    seedBranchesJson = seedBranches,
                    customBypassDomains = extraBypass,
                )
            }
            lastProbeReport = report
            candidates = report.candidates
            saveProbeCandidates(prefs, report.candidates)
            telegramDcs = report.telegramDcs
            val best = report.bestCandidateId?.let { id -> report.candidates.firstOrNull { it.id == id } }
            if (best != null) {
                applyCandidateStrategy(best)
                if (stats.running) {
                    startBypass()
                }
                notify("Подобран #1: ${best.name} (${best.passed}/${best.total} · G${report.generationsRun})")
            } else {
                notify(report.error ?: "Подбор завершён: домены недоступны")
            }
            probing = false
        }
    }

    Scaffold(
        containerColor = ZeroDpiColors.Bg,
        snackbarHost = {
            SnackbarHost(hostState = snackbarHostState) { data ->
                Snackbar(
                    snackbarData = data,
                    shape = RoundedCornerShape(0.dp),
                    containerColor = ZeroDpiColors.Panel,
                    contentColor = ZeroDpiColors.Text,
                    actionColor = ZeroDpiColors.Accent,
                    modifier = Modifier.border(1.dp, ZeroDpiColors.Accent),
                )
            }
        },
        topBar = {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(ZeroDpiColors.Panel)
                    .statusBarsPadding()
                    .border(1.dp, ZeroDpiColors.Grid)
                    .padding(horizontal = 14.dp, vertical = 10.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    ZeroDpiLogoBadge(size = 28.dp)
                    Text(
                        text = when (currentTab) {
                            MainTab.DECK -> "ZeroDPI"
                            MainTab.PROBE -> "Автоподбор"
                            MainTab.ROUTES -> "Маршрутизация"
                            MainTab.SYNC -> "QR-Синхронизация"
                        },
                        fontFamily = FontFamily.Monospace,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold,
                        color = ZeroDpiColors.Text,
                    )
                }
                val appVer = BuildConfig.VERSION_NAME.ifBlank { coreVersion }
                StatusChip(
                    text = when (currentTab) {
                        MainTab.DECK -> if (stats.running) "v$appVer · LIVE" else "v$appVer"
                        MainTab.PROBE -> "БЕЗ ROOT"
                        MainTab.ROUTES -> "4 ПОЛОСЫ"
                        MainTab.SYNC -> importedSync?.formatLabel ?: "ZDPI-QR1"
                    },
                    tone = if (stats.running && currentTab == MainTab.DECK) ChipTone.OK else ChipTone.ACCENT,
                )
            }
        },
        bottomBar = {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(ZeroDpiColors.Panel)
                    .navigationBarsPadding()
                    .border(1.dp, ZeroDpiColors.Grid)
                    .height(56.dp),
            ) {
                MainTab.entries.forEach { tab ->
                    val active = currentTab == tab
                    val tint = if (active) ZeroDpiColors.Accent else ZeroDpiColors.Muted
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxSize()
                            .background(if (active) Color(0x0D22D3EE) else Color.Transparent)
                            .clickable { currentTabName = tab.name },
                    ) {
                        if (active) {
                            Box(
                                modifier = Modifier
                                    .align(Alignment.TopCenter)
                                    .padding(horizontal = 12.dp)
                                    .fillMaxWidth()
                                    .height(2.dp)
                                    .background(ZeroDpiColors.Accent),
                            )
                        }
                        Column(
                            modifier = Modifier.align(Alignment.Center),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(3.dp),
                        ) {
                            NavVectorIcon(kind = tab.index, tint = tint)
                            Text(
                                text = tab.label,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = tint,
                                maxLines = 1,
                            )
                        }
                    }
                }
            }
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 14.dp, vertical = 12.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            when (currentTab) {
                MainTab.DECK -> DeckTabContent(
                    stats = stats,
                    selectedMode = selectedMode,
                    networkKey = networkKey,
                    activeStrategyLabel = importedSync?.strategyName
                        ?: selectedCandidate?.name
                        ?: "TLS Record Split + OOB",
                    canRollback = canRollback,
                    enableDoh = enableDoh,
                    tgProxyEnabled = tgProxyEnabled,
                    tgRelayUrlInput = tgRelayUrlInput,
                    statusMessage = statusMessage,
                    showDiagnostics = showDiagnostics,
                    diagnostics = diagnostics,
                    onToggleStartStop = { if (stats.running) stopBypass() else startBypass() },
                    onRollback = {
                        val restored = restoreRollbackSnapshot(prefs)
                        canRollback = false
                        if (restored != null) {
                            val (oldCand, oldSync) = restored
                            if (oldCand != null) {
                                selectedCandidate = oldCand
                                saveSelectedCandidate(prefs, oldCand)
                                saveNetworkProfile(prefs, networkKey, oldCand)
                            }
                            importedSync = oldSync
                            saveStoredSync(prefs, oldSync)
                            if (stats.running) {
                                startBypass()
                            }
                            val restoredLabel = oldSync?.strategyName ?: oldCand?.name ?: "предыдущий"
                            notify("Профиль откачен: $restoredLabel")
                        } else {
                            notify("Снимок отката пуст")
                        }
                    },
                    onToggleDoh = { enabled ->
                        enableDoh = enabled
                        prefs.edit().putBoolean("enable_doh", enabled).apply()
                        if (stats.running && selectedMode == UiCompatMode.MODE_B) {
                            startBypass()
                        } else {
                            notify(if (enabled) "Защищённый DNS (DoH) включён" else "DoH отключён (системный DNS)")
                        }
                    },
                    onToggleTgProxy = { enabled ->
                        tgProxyEnabled = enabled
                        prefs.edit().putBoolean("tg_proxy_enabled", enabled).apply()
                        if (stats.running) {
                            startBypass()
                        } else {
                            notify(if (enabled) "TG WS-Proxy включён" else "TG WS-Proxy выключен")
                        }
                    },
                    onTgRelayInputChange = { tgRelayUrlInput = it },
                    onSaveTgRelay = {
                        val raw = tgRelayUrlInput.trim()
                        val bareDomainRegex = Regex("^[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}(:[0-9]{1,5})?$")
                        val normalized = when {
                            raw.isEmpty() -> ""
                            raw.startsWith("wss://") || raw.startsWith("ws://") || raw.startsWith("cfproxy://") -> raw
                            bareDomainRegex.matches(raw) -> "cfproxy://$raw"
                            else -> null
                        }
                        if (normalized == null) {
                            notify("Укажите wss://..., ws://..., cfproxy://домен или домен")
                        } else {
                            tgRelayUrlInput = normalized
                            savedTgRelayUrl = normalized
                            prefs.edit().putString("tg_relay_url", normalized).apply()
                            notify(
                                if (normalized.isEmpty()) {
                                    "WSS-релей очищен (прямой режим DC2/DC4)"
                                } else {
                                    "Релей сохранён для DC1/DC3/DC5"
                                },
                            )
                            if (stats.running && tgProxyEnabled) {
                                startBypass()
                            }
                        }
                    },
                    onOpenTelegram = {
                        val openLink: () -> Unit = {
                            val link = stats.mtprotoLink ?: DEFAULT_MTPROTO_LINK
                            val tgUri = Uri.parse(link)
                            runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, tgUri)) }
                                .onFailure { notify("Клиент Telegram не найден для tg://proxy") }
                        }
                        if (!stats.running || !tgProxyEnabled) {
                            tgProxyEnabled = true
                            prefs.edit().putBoolean("tg_proxy_enabled", true).apply()
                            startBypass { ok ->
                                if (ok) {
                                    openLink()
                                }
                            }
                        } else {
                            openLink()
                        }
                    },
                    onCopyMtproto = {
                        val link = stats.mtprotoLink ?: DEFAULT_MTPROTO_LINK
                        copyToClipboard(context, "ZeroDPI MTProto", link)
                        notify("MTProto ссылка скопирована в буфер")
                    },
                    onGoToProbe = { currentTabName = MainTab.PROBE.name },
                    onToggleDiagnostics = { showDiagnostics = !showDiagnostics },
                    onRefreshDiagnostics = {
                        scope.launch {
                            diagnostics = withContext(Dispatchers.IO) { NativeBridge.diagnostics() }
                        }
                    },
                    onCopyDiagnostics = {
                        val d = diagnostics
                        val dump = buildString {
                            appendLine("ZeroDPI Android v${BuildConfig.VERSION_NAME.ifBlank { coreVersion }} ($networkKey)")
                            appendLine("mode=${d.stats.mode} running=${d.stats.running} split=${d.stats.splitHellosSent} doh=${d.stats.dohQueries} tgWs=${d.stats.tgWsConnections} mt=${d.stats.mtprotoTunneled} conn=${d.stats.connectionsTotal}")
                            appendLine("dc24Healthy=${d.stats.dc24Healthy} lastErr=${d.stats.lastError ?: "none"}")
                            appendLine("--- LOGS ---")
                            d.logs.takeLast(50).forEach { appendLine(it) }
                        }
                        copyToClipboard(context, "ZeroDPI Diagnostics", dump)
                        notify("Диагностика и логи скопированы")
                    },
                )

                MainTab.PROBE -> ProbeTabContent(
                    probeDepth = probeDepth,
                    probing = probing,
                    candidates = candidates,
                    selectedCandidateId = selectedCandidate?.id,
                    lastReport = lastProbeReport,
                    telegramDcs = telegramDcs,
                    hubTopList = hubTopList,
                    hubLoading = hubLoading,
                    hubError = hubError,
                    onChangeDepth = { depth ->
                        probeDepth = depth
                        if (!probing) {
                            scope.launch {
                                candidates = withContext(Dispatchers.IO) {
                                    NativeBridge.probeCandidates(depth.wireId)
                                }
                            }
                        }
                    },
                    onRunProbe = { launchAutoProbe() },
                    onSelectCandidate = { cand ->
                        applyCandidateStrategy(cand)
                        notify("Выбрана стратегия: ${cand.name}")
                        if (stats.running) {
                            startBypass()
                        }
                    },
                    onFetchHubTop = {
                        if (!hubLoading) {
                            hubLoading = true
                            hubError = null
                            scope.launch {
                                val (items, err) = withContext(Dispatchers.IO) {
                                    NativeBridge.fetchHubTop()
                                }
                                hubTopList = items
                                hubError = err
                                hubLoading = false
                                if (err != null) {
                                    notify("Hub: $err")
                                } else {
                                    notify("Загружено ${items.size} стратегий с zerodpi.space")
                                }
                            }
                        }
                    },
                    onApplyHubStrategy = { item ->
                        val cand = MobileProbeCandidate(
                            id = "hub-${item.shortHash.ifBlank { item.rank.toString() }}",
                            name = "Hub #${item.rank}: ${item.name}",
                            splitChunkLen = item.splitChunkLen,
                            fakeTtl = item.fakeTtl,
                            desyncKind = item.desyncKind,
                            branchPoliciesJson = item.branchPoliciesJson,
                        )
                        applyCandidateStrategy(cand)
                        if (candidates.none { it.id == cand.id }) {
                            candidates = listOf(cand) + candidates
                        }
                        if (stats.running) {
                            startBypass()
                        }
                        notify("Применён Hub-профиль: ${item.name}")
                    },
                    onOpenHubTop = {
                        val uri = Uri.parse("https://zerodpi.space")
                        runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, uri)) }
                            .onFailure { notify("Не удалось открыть https://zerodpi.space") }
                    },
                )

                MainTab.ROUTES -> RoutesTabContent(
                    selectedMode = selectedMode,
                    tgProxyEnabled = tgProxyEnabled,
                    vpnUriInput = vpnUriInput,
                    savedVpnSummary = savedVpnSummary,
                    savedSubUrl = savedSubUrl,
                    subNodes = subNodes,
                    selectedSubNodeName = selectedSubNodeName,
                    subLoading = subLoading,
                    subPings = subPings,
                    subPinging = subPinging,
                    subPingProgress = subPingProgress,
                    sortSubByPing = sortSubByPing,
                    showVpnKeyEditor = showVpnKeyEditor,
                    onToggleVpnKeyEditor = { showVpnKeyEditor = !showVpnKeyEditor },
                    onOpenVpnPicker = { showVpnPickerSheet = true },
                    onToggleSortSubByPing = { sortSubByPing = !sortSubByPing },
                    exclusions = disallowedPackages,
                    showExclusions = showExclusions,
                    happExportPreview = happExportPreview,
                    customBypassDomains = customBypassDomains,
                    directDomains = directDomains,
                    customVpnDomains = customVpnDomains,
                    installedApps = installedApps,
                    appsLoading = appsLoading,
                    appSearchQuery = appSearchQuery,
                    onAppSearchQueryChange = { appSearchQuery = it },
                    onAddCustomDomain = { bucket, raw ->
                        val norm = normalizeDomainEntry(raw)
                        if (norm.isEmpty() || norm.contains(' ') || !norm.contains('.')) {
                            notify("Введите корректный домен, например domain.com")
                        } else {
                            when (bucket) {
                                DomainBucket.BYPASS -> if (!customBypassDomains.contains(norm)) {
                                    customBypassDomains = customBypassDomains + norm
                                    saveStringListPref(prefs, "custom_bypass_domains", customBypassDomains)
                                }
                                DomainBucket.DIRECT -> if (!directDomains.contains(norm)) {
                                    directDomains = directDomains + norm
                                    saveStringListPref(prefs, "direct_domains", directDomains)
                                    if (stats.running) startBypass()
                                }
                                DomainBucket.VPN -> if (!customVpnDomains.contains(norm)) {
                                    customVpnDomains = customVpnDomains + norm
                                    saveStringListPref(prefs, "custom_vpn_domains", customVpnDomains)
                                    if (stats.running) startBypass()
                                }
                            }
                            notify("Добавлен домен ($norm) в «${bucket.label}»")
                        }
                    },
                    onRemoveCustomDomain = { bucket, host ->
                        when (bucket) {
                            DomainBucket.BYPASS -> {
                                customBypassDomains = customBypassDomains.filterNot { it == host }
                                saveStringListPref(prefs, "custom_bypass_domains", customBypassDomains)
                            }
                            DomainBucket.DIRECT -> {
                                directDomains = directDomains.filterNot { it == host }
                                saveStringListPref(prefs, "direct_domains", directDomains)
                                if (stats.running) startBypass()
                            }
                            DomainBucket.VPN -> {
                                customVpnDomains = customVpnDomains.filterNot { it == host }
                                saveStringListPref(prefs, "custom_vpn_domains", customVpnDomains)
                                if (stats.running) startBypass()
                            }
                        }
                        notify("Удалён домен: $host")
                    },
                    onTogglePackageExclusion = { pkg ->
                        val updated = if (disallowedPackages.contains(pkg)) {
                            disallowedPackages.filterNot { it == pkg }
                        } else {
                            disallowedPackages + pkg
                        }
                        disallowedPackages = updated
                        saveStringListPref(prefs, "disallowed_packages", updated)
                        if (stats.running && selectedMode == UiCompatMode.MODE_B) {
                            startBypass()
                        }
                    },
                    onResetExclusionsToDefault = {
                        disallowedPackages = ZeroDpiVpnService.DEFAULT_DISALLOWED_ANDROID_PACKAGES
                        saveStringListPref(prefs, "disallowed_packages", disallowedPackages)
                        if (stats.running && selectedMode == UiCompatMode.MODE_B) {
                            startBypass()
                        }
                        notify("Восстановлены исключения по умолчанию (${disallowedPackages.size})")
                    },
                    onSelectMode = { mode ->
                        val changed = selectedMode != mode
                        selectedMode = mode
                        prefs.edit().putString("selected_mode", mode.wireId).apply()
                        notify("Режим: ${mode.title}")
                        if (changed && stats.running) {
                            startBypass()
                        }
                    },
                    onVpnUriInputChange = { vpnUriInput = it },
                    onSaveVpnUri = {
                        val trimmed = vpnUriInput.trim()
                        if (trimmed.isEmpty()) {
                            notify("Вставьте HTTPS-подписку или ключ (VLESS / Trojan / Hy2 / SS / SOCKS5 / WG)")
                        } else if (trimmed.startsWith("http://", ignoreCase = true)) {
                            notify("Подписка должна использовать HTTPS (https://...)")
                        } else if (trimmed.startsWith("https://", ignoreCase = true)) {
                            if (!subLoading) {
                                subLoading = true
                                scope.launch {
                                    try {
                                        val (body, title) = withContext(Dispatchers.IO) {
                                            fetchSubscriptionHttpsSsrfSafe(context, trimmed)
                                        }
                                        val parsedJson = withContext(Dispatchers.IO) {
                                            NativeBridge.parseSubscriptionBodyJson(body)
                                        }
                                        if (!parsedJson.optBoolean("ok", false)) {
                                            notify("Ошибка разбора подписки: ${parsedJson.optString("error")}")
                                        } else {
                                            val arr = parsedJson.optJSONArray("nodes") ?: JSONArray()
                                            val parsedNodes = buildList {
                                                for (i in 0 until arr.length()) {
                                                    val o = arr.optJSONObject(i) ?: continue
                                                    val nodeUri = o.optString("uri", "").trim()
                                                    if (nodeUri.isNotEmpty()) {
                                                        add(
                                                            SubscriptionNodeItem(
                                                                name = o.optString("name", "").ifBlank { "Узел #${i + 1}" },
                                                                uri = nodeUri,
                                                                protocol = o.optString("protocol", ""),
                                                                summary = o.optString("summary", ""),
                                                                host = o.optString("host", ""),
                                                                port = o.optInt("port", 0),
                                                            ),
                                                        )
                                                    }
                                                }
                                            }
                                            if (parsedNodes.isEmpty()) {
                                                notify("В подписке не найдено ни одного узла")
                                            } else {
                                                val chosen = parsedNodes.firstOrNull {
                                                    it.name.equals(selectedSubNodeName, ignoreCase = true)
                                                } ?: parsedNodes.first()
                                                val validRes = withContext(Dispatchers.IO) {
                                                    NativeBridge.validateVpnUri(chosen.uri)
                                                }
                                                if (validRes.optBoolean("ok", false) && validRes.optBoolean("valid", false)) {
                                                    val nodeSummary = validRes.optString("summary", chosen.summary)
                                                    val titleTag = title?.let { " [$it]" }.orEmpty()
                                                    val displaySummary = "${chosen.name}$titleTag · $nodeSummary"
                                                    savedSubUrl = trimmed
                                                    subNodes = parsedNodes
                                                    subPings = emptyMap()
                                                    sortSubByPing = false
                                                    selectedSubGroup = ""
                                                    showVpnKeyEditor = false
                                                    selectedSubNodeName = chosen.name
                                                    savedVpnUri = chosen.uri
                                                    savedVpnSummary = displaySummary
                                                    vpnUriInput = ""
                                                    VpnSecretStore.saveSubscription(
                                                        prefs = prefs,
                                                        subUrl = trimmed,
                                                        nodeUri = chosen.uri,
                                                        summary = displaySummary,
                                                        selectedNodeName = chosen.name,
                                                        nodes = parsedNodes,
                                                    )
                                                    notify("Подписка загружена (${parsedNodes.size} узлов): ${chosen.name}")
                                                } else {
                                                    notify("Некорректный узел подписки: ${validRes.optString("error")}")
                                                }
                                            }
                                        }
                                    } catch (e: Throwable) {
                                        notify("Ошибка загрузки подписки: ${e.message ?: e.javaClass.simpleName}")
                                    } finally {
                                        subLoading = false
                                    }
                                }
                            }
                        } else {
                            scope.launch {
                                val res = withContext(Dispatchers.IO) { NativeBridge.validateVpnUri(trimmed) }
                                if (res.optBoolean("ok", false) && res.optBoolean("valid", false)) {
                                    val summary = res.optString("summary", "VPN ключ сохранён")
                                    savedSubUrl = ""
                                    subNodes = emptyList()
                                    subPings = emptyMap()
                                    sortSubByPing = false
                                    selectedSubGroup = ""
                                    showVpnKeyEditor = false
                                    selectedSubNodeName = ""
                                    savedVpnUri = trimmed
                                    savedVpnSummary = summary
                                    vpnUriInput = ""
                                    VpnSecretStore.save(prefs, trimmed, summary)
                                    notify("VPN-ключ проверен и сохранён: $summary")
                                } else {
                                    notify("Неверный VPN-ключ: ${res.optString("error")}")
                                }
                            }
                        }
                    },
                    onRefreshVpnSub = {
                        val sub = savedSubUrl.trim()
                        if (sub.isEmpty()) {
                            notify("HTTPS-подписка не настроена")
                        } else if (!subLoading) {
                            subLoading = true
                            scope.launch {
                                try {
                                    val (body, title) = withContext(Dispatchers.IO) {
                                        fetchSubscriptionHttpsSsrfSafe(context, sub)
                                    }
                                    val parsedJson = withContext(Dispatchers.IO) {
                                        NativeBridge.parseSubscriptionBodyJson(body)
                                    }
                                    if (!parsedJson.optBoolean("ok", false)) {
                                        notify("Ошибка обновления: ${parsedJson.optString("error")}")
                                    } else {
                                        val arr = parsedJson.optJSONArray("nodes") ?: JSONArray()
                                        val parsedNodes = buildList {
                                            for (i in 0 until arr.length()) {
                                                val o = arr.optJSONObject(i) ?: continue
                                                val nodeUri = o.optString("uri", "").trim()
                                                if (nodeUri.isNotEmpty()) {
                                                    add(
                                                        SubscriptionNodeItem(
                                                            name = o.optString("name", "").ifBlank { "Узел #${i + 1}" },
                                                            uri = nodeUri,
                                                            protocol = o.optString("protocol", ""),
                                                            summary = o.optString("summary", ""),
                                                            host = o.optString("host", ""),
                                                            port = o.optInt("port", 0),
                                                        ),
                                                    )
                                                }
                                            }
                                        }
                                        val chosen = parsedNodes.firstOrNull {
                                            it.name.equals(selectedSubNodeName, ignoreCase = true)
                                        } ?: parsedNodes.firstOrNull()
                                        if (chosen == null) {
                                            notify("Подписка пуста")
                                        } else {
                                            val validRes = withContext(Dispatchers.IO) {
                                                NativeBridge.validateVpnUri(chosen.uri)
                                            }
                                            if (validRes.optBoolean("ok", false) && validRes.optBoolean("valid", false)) {
                                                val nodeSummary = validRes.optString("summary", chosen.summary)
                                                val titleTag = title?.let { " [$it]" }.orEmpty()
                                                val displaySummary = "${chosen.name}$titleTag · $nodeSummary"
                                                subNodes = parsedNodes
                                                subPings = emptyMap()
                                                sortSubByPing = false
                                                selectedSubGroup = ""
                                                selectedSubNodeName = chosen.name
                                                savedVpnUri = chosen.uri
                                                savedVpnSummary = displaySummary
                                                VpnSecretStore.saveSubscription(
                                                    prefs = prefs,
                                                    subUrl = sub,
                                                    nodeUri = chosen.uri,
                                                    summary = displaySummary,
                                                    selectedNodeName = chosen.name,
                                                    nodes = parsedNodes,
                                                )
                                                notify("Подписка обновлена (${parsedNodes.size} узлов): ${chosen.name}")
                                            } else {
                                                notify("Ошибка узла подписки: ${validRes.optString("error")}")
                                            }
                                        }
                                    }
                                } catch (e: Throwable) {
                                    notify("Не удалось обновить подписку: ${e.message ?: e.javaClass.simpleName}")
                                } finally {
                                    subLoading = false
                                }
                            }
                        }
                    },
                    onPingVpnSub = {
                        if (subNodes.isEmpty()) {
                            notify("Нет серверов для пинга")
                        } else if (!subPinging && !subLoading) {
                            subPinging = true
                            subPingProgress = "0/${subNodes.size}"
                            scope.launch {
                                try {
                                    val results = pingSubscriptionNodes(subNodes) { done, total ->
                                        subPingProgress = "$done/$total"
                                    }
                                    subPings = results
                                    sortSubByPing = true
                                    val okRtts = results.values.filterNotNull()
                                    val minMs = okRtts.minOrNull()
                                    if (minMs != null) {
                                        notify("Пинг готов: ${okRtts.size}/${subNodes.size} доступно (лучший ${minMs} ms)")
                                    } else {
                                        notify("Ни один сервер не ответил на пинг")
                                    }
                                } catch (e: Throwable) {
                                    notify("Ошибка пинга: ${e.message ?: e.javaClass.simpleName}")
                                } finally {
                                    subPinging = false
                                    subPingProgress = ""
                                }
                            }
                        }
                    },
                    onSelectFastestSubNode = {
                        val fastest = subNodes
                            .mapNotNull { n -> subPings[n.uri]?.let { ms -> n to ms } }
                            .minByOrNull { it.second }
                            ?.first
                        if (fastest == null) {
                            notify("Сначала нажмите «Пинг»")
                        } else {
                            scope.launch {
                                val validRes = withContext(Dispatchers.IO) { NativeBridge.validateVpnUri(fastest.uri) }
                                if (validRes.optBoolean("ok", false) && validRes.optBoolean("valid", false)) {
                                    val nodeSummary = validRes.optString("summary", fastest.summary)
                                    val ms = subPings[fastest.uri]
                                    val displaySummary = "${fastest.name} · $nodeSummary"
                                    selectedSubNodeName = fastest.name
                                    savedVpnUri = fastest.uri
                                    savedVpnSummary = displaySummary
                                    VpnSecretStore.saveSubscription(
                                        prefs = prefs,
                                        subUrl = savedSubUrl,
                                        nodeUri = fastest.uri,
                                        summary = displaySummary,
                                        selectedNodeName = fastest.name,
                                        nodes = subNodes,
                                    )
                                    notify("Выбран лучший: ${fastest.name}${ms?.let { " (${it} ms)" }.orEmpty()}")
                                    showVpnPickerSheet = false
                                } else {
                                    notify("Некорректный узел: ${validRes.optString("error")}")
                                }
                            }
                        }
                    },
                    onSelectSubNode = { node ->
                        scope.launch {
                            val validRes = withContext(Dispatchers.IO) { NativeBridge.validateVpnUri(node.uri) }
                            if (validRes.optBoolean("ok", false) && validRes.optBoolean("valid", false)) {
                                val nodeSummary = validRes.optString("summary", node.summary)
                                val displaySummary = "${node.name} · $nodeSummary"
                                selectedSubNodeName = node.name
                                savedVpnUri = node.uri
                                savedVpnSummary = displaySummary
                                VpnSecretStore.saveSubscription(
                                    prefs = prefs,
                                    subUrl = savedSubUrl,
                                    nodeUri = node.uri,
                                    summary = displaySummary,
                                    selectedNodeName = node.name,
                                    nodes = subNodes,
                                )
                                notify("Выбран узел: ${node.name}")
                                showVpnPickerSheet = false
                            } else {
                                notify("Некорректный узел: ${validRes.optString("error")}")
                            }
                        }
                    },
                    onClearVpnUri = {
                        savedVpnUri = ""
                        savedVpnSummary = ""
                        savedSubUrl = ""
                        subNodes = emptyList()
                        subPings = emptyMap()
                        sortSubByPing = false
                        selectedSubGroup = ""
                        showVpnPickerSheet = false
                        showVpnKeyEditor = false
                        selectedSubNodeName = ""
                        vpnUriInput = ""
                        VpnSecretStore.clear(prefs)
                        notify("Подписка и VPN-ключ удалены")
                    },
                    onExportHapp = {
                        scope.launch {
                            val exported = withContext(Dispatchers.IO) {
                                NativeBridge.exportHappChain(buildCurrentConfigJson())
                            }
                            if (exported.optBoolean("ok", false)) {
                                val jsonText = exported.optString("config_json")
                                happExportPreview = jsonText
                                copyToClipboard(context, "ZeroDPI Happ Chain", jsonText)
                                notify("JSON для Happ / sing-box скопирован")
                            } else {
                                notify("Ошибка экспорта: ${exported.optString("error")}")
                            }
                        }
                    },
                    onToggleExclusions = {
                        val opening = !showExclusions
                        showExclusions = opening
                        if (opening && installedApps.isEmpty() && !appsLoading) {
                            appsLoading = true
                            scope.launch {
                                installedApps = withContext(Dispatchers.IO) { loadInstalledApps(context) }
                                appsLoading = false
                            }
                        }
                    },
                )

                MainTab.SYNC -> SyncTabContent(
                    syncInput = syncInput,
                    importedSync = importedSync,
                    onSyncInputChange = { syncInput = it },
                    onLaunchScanner = { launchQrScanner() },
                    onPasteClipboard = {
                        val clip = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                        val primary = clip?.primaryClip
                        val text = if (primary != null && primary.itemCount > 0) {
                            primary.getItemAt(0)?.coerceToText(context)?.toString().orEmpty()
                        } else {
                            ""
                        }
                        if (text.isNotBlank()) {
                            syncInput = text.trim()
                            notify("Код синхронизации вставлен из буфера")
                        } else {
                            notify("Буфер обмена пуст")
                        }
                    },
                    onImportBundle = { importSyncCode(syncInput) },
                    onApplyAndSwitchToDeck = {
                        startBypass()
                        currentTabName = MainTab.DECK.name
                    },
                )
            }
        }
    }

    if (showVpnPickerSheet && savedSubUrl.isNotBlank()) {
        VpnServerPickerSheet(
            subNodes = subNodes,
            selectedSubNodeName = selectedSubNodeName,
            subLoading = subLoading,
            subPings = subPings,
            subPinging = subPinging,
            subPingProgress = subPingProgress,
            sortSubByPing = sortSubByPing,
            selectedGroup = selectedSubGroup,
            onSelectGroup = { selectedSubGroup = it },
            onToggleSortByPing = { sortSubByPing = !sortSubByPing },
            onPingVpnSub = {
                if (subNodes.isEmpty()) {
                    notify("Нет серверов для пинга")
                } else if (!subPinging && !subLoading) {
                    subPinging = true
                    subPingProgress = "0/${subNodes.size}"
                    scope.launch {
                        try {
                            val results = pingSubscriptionNodes(subNodes) { done, total ->
                                subPingProgress = "$done/$total"
                            }
                            subPings = results
                            sortSubByPing = true
                            val okRtts = results.values.filterNotNull()
                            val minMs = okRtts.minOrNull()
                            if (minMs != null) {
                                notify("Пинг готов: ${okRtts.size}/${subNodes.size} доступно (лучший ${minMs} ms)")
                            } else {
                                notify("Ни один сервер не ответил на пинг")
                            }
                        } catch (e: Throwable) {
                            notify("Ошибка пинга: ${e.message ?: e.javaClass.simpleName}")
                        } finally {
                            subPinging = false
                            subPingProgress = ""
                        }
                    }
                }
            },
            onRefreshVpnSub = {
                val sub = savedSubUrl.trim()
                if (sub.isNotEmpty() && !subLoading) {
                    subLoading = true
                    scope.launch {
                        try {
                            val (body, title) = withContext(Dispatchers.IO) {
                                fetchSubscriptionHttpsSsrfSafe(context, sub)
                            }
                            val parsedJson = withContext(Dispatchers.IO) {
                                NativeBridge.parseSubscriptionBodyJson(body)
                            }
                            if (!parsedJson.optBoolean("ok", false)) {
                                notify("Ошибка обновления: ${parsedJson.optString("error")}")
                            } else {
                                val arr = parsedJson.optJSONArray("nodes") ?: JSONArray()
                                val parsedNodes = buildList {
                                    for (i in 0 until arr.length()) {
                                        val o = arr.optJSONObject(i) ?: continue
                                        val nodeUri = o.optString("uri", "").trim()
                                        if (nodeUri.isNotEmpty()) {
                                            add(
                                                SubscriptionNodeItem(
                                                    name = o.optString("name", "").ifBlank { "Узел #${i + 1}" },
                                                    uri = nodeUri,
                                                    protocol = o.optString("protocol", ""),
                                                    summary = o.optString("summary", ""),
                                                    host = o.optString("host", ""),
                                                    port = o.optInt("port", 0),
                                                ),
                                            )
                                        }
                                    }
                                }
                                val chosen = parsedNodes.firstOrNull {
                                    it.name.equals(selectedSubNodeName, ignoreCase = true)
                                } ?: parsedNodes.firstOrNull()
                                if (chosen != null) {
                                    val validRes = withContext(Dispatchers.IO) {
                                        NativeBridge.validateVpnUri(chosen.uri)
                                    }
                                    if (validRes.optBoolean("ok", false) && validRes.optBoolean("valid", false)) {
                                        val nodeSummary = validRes.optString("summary", chosen.summary)
                                        val titleTag = title?.let { " [$it]" }.orEmpty()
                                        val displaySummary = "${chosen.name}$titleTag · $nodeSummary"
                                        subNodes = parsedNodes
                                        subPings = emptyMap()
                                        sortSubByPing = false
                                        selectedSubGroup = ""
                                        selectedSubNodeName = chosen.name
                                        savedVpnUri = chosen.uri
                                        savedVpnSummary = displaySummary
                                        VpnSecretStore.saveSubscription(
                                            prefs = prefs,
                                            subUrl = sub,
                                            nodeUri = chosen.uri,
                                            summary = displaySummary,
                                            selectedNodeName = chosen.name,
                                            nodes = parsedNodes,
                                        )
                                        notify("Подписка обновлена (${parsedNodes.size} узлов)")
                                    }
                                }
                            }
                        } catch (e: Throwable) {
                            notify("Не удалось обновить подписку: ${e.message ?: e.javaClass.simpleName}")
                        } finally {
                            subLoading = false
                        }
                    }
                }
            },
            onSelectFastest = {
                val fastest = subNodes
                    .mapNotNull { n -> subPings[n.uri]?.let { ms -> n to ms } }
                    .minByOrNull { it.second }
                    ?.first
                if (fastest == null) {
                    notify("Сначала нажмите «Пинг»")
                } else {
                    scope.launch {
                        val validRes = withContext(Dispatchers.IO) { NativeBridge.validateVpnUri(fastest.uri) }
                        if (validRes.optBoolean("ok", false) && validRes.optBoolean("valid", false)) {
                            val nodeSummary = validRes.optString("summary", fastest.summary)
                            val ms = subPings[fastest.uri]
                            val displaySummary = "${fastest.name} · $nodeSummary"
                            selectedSubNodeName = fastest.name
                            savedVpnUri = fastest.uri
                            savedVpnSummary = displaySummary
                            VpnSecretStore.saveSubscription(
                                prefs = prefs,
                                subUrl = savedSubUrl,
                                nodeUri = fastest.uri,
                                summary = displaySummary,
                                selectedNodeName = fastest.name,
                                nodes = subNodes,
                            )
                            notify("Выбран лучший: ${fastest.name}${ms?.let { " (${it} ms)" }.orEmpty()}")
                            showVpnPickerSheet = false
                        }
                    }
                }
            },
            onSelectNode = { node ->
                scope.launch {
                    val validRes = withContext(Dispatchers.IO) { NativeBridge.validateVpnUri(node.uri) }
                    if (validRes.optBoolean("ok", false) && validRes.optBoolean("valid", false)) {
                        val nodeSummary = validRes.optString("summary", node.summary)
                        val displaySummary = "${node.name} · $nodeSummary"
                        selectedSubNodeName = node.name
                        savedVpnUri = node.uri
                        savedVpnSummary = displaySummary
                        VpnSecretStore.saveSubscription(
                            prefs = prefs,
                            subUrl = savedSubUrl,
                            nodeUri = node.uri,
                            summary = displaySummary,
                            selectedNodeName = node.name,
                            nodes = subNodes,
                        )
                        notify("Выбран узел: ${node.name}")
                        showVpnPickerSheet = false
                    } else {
                        notify("Некорректный узел: ${validRes.optString("error")}")
                    }
                }
            },
            onDeleteSubscription = {
                savedVpnUri = ""
                savedVpnSummary = ""
                savedSubUrl = ""
                subNodes = emptyList()
                subPings = emptyMap()
                sortSubByPing = false
                selectedSubGroup = ""
                showVpnPickerSheet = false
                showVpnKeyEditor = false
                selectedSubNodeName = ""
                vpnUriInput = ""
                VpnSecretStore.clear(prefs)
                notify("Подписка и VPN-ключ удалены")
            },
            onDismiss = { showVpnPickerSheet = false },
        )
    }
}

@Composable
private fun DeckTabContent(
    stats: MobileStats,
    selectedMode: UiCompatMode,
    networkKey: String,
    activeStrategyLabel: String,
    canRollback: Boolean,
    enableDoh: Boolean,
    tgProxyEnabled: Boolean,
    tgRelayUrlInput: String,
    statusMessage: String,
    showDiagnostics: Boolean,
    diagnostics: MobileDiagnostics,
    onToggleStartStop: () -> Unit,
    onRollback: () -> Unit,
    onToggleDoh: (Boolean) -> Unit,
    onToggleTgProxy: (Boolean) -> Unit,
    onTgRelayInputChange: (String) -> Unit,
    onSaveTgRelay: () -> Unit,
    onOpenTelegram: () -> Unit,
    onCopyMtproto: () -> Unit,
    onGoToProbe: () -> Unit,
    onToggleDiagnostics: () -> Unit,
    onRefreshDiagnostics: () -> Unit,
    onCopyDiagnostics: () -> Unit,
) {
    ZeroDpiBlock(hero = true) {
        SectionHeader(
            title = "01 // СТАТУС",
            rightText = "${selectedMode.shortLabel} · $networkKey · ${if (stats.running) "LIVE" else "IDLE"}",
        )
        Text(
            text = if (stats.running) "Обход активен" else "Обход отключён",
            fontSize = 20.sp,
            fontWeight = FontWeight.Bold,
            color = ZeroDpiColors.Text,
        )
        Spacer(modifier = Modifier.height(3.dp))
        Text(
            text = "$activeStrategyLabel · ${selectedMode.shortLabel}",
            fontFamily = FontFamily.Monospace,
            fontSize = 11.5.sp,
            color = ZeroDpiColors.Muted,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        Spacer(modifier = Modifier.height(10.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            MetricTile(
                "TG WS",
                maxOf(stats.tgWsConnections, stats.mtprotoTunneled).toString(),
                ZeroDpiColors.Accent,
                Modifier.weight(1f),
            )
            MetricTile("SPLIT", stats.splitHellosSent.toString(), ZeroDpiColors.OkText, Modifier.weight(1f))
            MetricTile("DoH", stats.dohQueries.toString(), ZeroDpiColors.Accent, Modifier.weight(1f))
            MetricTile("ТРАФИК", formatBytes(stats.bytesTx + stats.bytesRx), ZeroDpiColors.Text, Modifier.weight(1f))
        }
        Spacer(modifier = Modifier.height(10.dp))
        TacticalButton(
            text = if (stats.running) "Остановить обход" else "Запустить обход",
            onClick = onToggleStartStop,
            tone = if (stats.running) ButtonTone.STOP else ButtonTone.CTA,
            modifier = Modifier.fillMaxWidth(),
        )
        if (canRollback) {
            Spacer(modifier = Modifier.height(7.dp))
            TacticalButton(
                text = "Откатить профиль",
                onClick = onRollback,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }

    if (selectedMode == UiCompatMode.MODE_A) {
        ZeroDpiBlock(borderColor = Color(0x6622D3EE)) {
            SectionHeader(title = "01A // КАК ПОДКЛЮЧИТЬ MODE A", rightText = "SOCKS5 127.0.0.1:10808")
            Text(
                text = "Mode A запускает локальный SOCKS5 (127.0.0.1:10808) и MTProto для Telegram (127.0.0.1:14443) для приложений с поддержкой прокси. Для обхода во всех приложениях (Chrome, YouTube, Discord) переключитесь на Mode B VPN во вкладке «Маршруты».",
                fontSize = 11.5.sp,
                color = ZeroDpiColors.Muted,
            )
        }
    } else if (selectedMode == UiCompatMode.MODE_B) {
        ZeroDpiBlock(borderColor = Color(0x6622C55E)) {
            SectionHeader(
                title = "01B // MODE B VPN",
                rightText = if (enableDoh) "TUN + DoH" else "TUN 10.88.0.2/32",
                rightColor = ZeroDpiColors.OkText,
            )
            Text(
                text = "Локальный TUN 10.88.0.2/32 · Банки РФ и игры исключены (DIRECT) · TCP Fake-TTL + QUIC + TG WS",
                fontSize = 11.5.sp,
                color = ZeroDpiColors.Muted,
            )
            Spacer(modifier = Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        "Защищённый DNS (DoH)",
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = ZeroDpiColors.Text,
                    )
                    Text(
                        "Шифрование DNS через 1.1.1.1 / 8.8.8.8 против подмены",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.sp,
                        color = ZeroDpiColors.Muted,
                    )
                }
                Switch(
                    checked = enableDoh,
                    onCheckedChange = onToggleDoh,
                    colors = SwitchDefaults.colors(
                        checkedThumbColor = Color(0xFF06141B),
                        checkedTrackColor = ZeroDpiColors.Accent,
                        uncheckedThumbColor = ZeroDpiColors.Muted,
                        uncheckedTrackColor = ZeroDpiColors.Inset,
                    ),
                )
            }
        }
    }

    ZeroDpiBlock {
        SectionHeader(
            title = "02 // TELEGRAM WS",
            rightText = if (tgProxyEnabled) "MTPROTO 127.0.0.1:14443" else "ВЫКЛ",
            rightColor = if (tgProxyEnabled) ZeroDpiColors.OkText else ZeroDpiColors.Muted,
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("Встроенный WS-Proxy", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = ZeroDpiColors.Text)
                Text(
                    "MTProto + SOCKS5 → DC2/DC4 (149.154.167.220) + WSS",
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    color = ZeroDpiColors.Muted,
                )
            }
            Switch(
                checked = tgProxyEnabled,
                onCheckedChange = onToggleTgProxy,
                colors = SwitchDefaults.colors(
                    checkedThumbColor = Color(0xFF06141B),
                    checkedTrackColor = ZeroDpiColors.Accent,
                    uncheckedThumbColor = ZeroDpiColors.Muted,
                    uncheckedTrackColor = ZeroDpiColors.Inset,
                ),
            )
        }
        if (!stats.lastError.isNullOrBlank()) {
            val isPartial = stats.dc24Healthy || stats.mtprotoTunneled > 0L
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = if (isPartial) {
                    "Частично (DC2/DC4 работают): ${stats.lastError}"
                } else {
                    "Ошибка прокси: ${stats.lastError}"
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(2.dp))
                    .background(if (isPartial) Color(0x22F59E0B) else ZeroDpiColors.BadDim)
                    .border(
                        1.dp,
                        if (isPartial) Color(0x85F59E0B) else Color(0x85EF4444),
                        RoundedCornerShape(2.dp),
                    )
                    .padding(horizontal = 8.dp, vertical = 6.dp),
                fontFamily = FontFamily.Monospace,
                fontSize = 10.5.sp,
                color = if (isPartial) Color(0xFFFCD34D) else ZeroDpiColors.BadText,
            )
        } else if (stats.running && tgProxyEnabled && (stats.dc24Healthy || stats.mtprotoTunneled > 0L)) {
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "DC2/DC4 активны · MTProto + WSS готов",
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(2.dp))
                    .background(Color(0x1E22C55E))
                    .border(1.dp, Color(0x6622C55E), RoundedCornerShape(2.dp))
                    .padding(horizontal = 8.dp, vertical = 6.dp),
                fontFamily = FontFamily.Monospace,
                fontSize = 10.5.sp,
                color = ZeroDpiColors.OkText,
            )
        }
        Spacer(modifier = Modifier.height(10.dp))
        TacticalButton(
            text = "Подключить Telegram в 1 тап",
            onClick = onOpenTelegram,
            tone = ButtonTone.ACCENT,
            enabled = tgProxyEnabled,
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(modifier = Modifier.height(7.dp))
        TacticalButton(
            text = "Копировать MTProto ссылку",
            onClick = onCopyMtproto,
            enabled = tgProxyEnabled,
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(modifier = Modifier.height(9.dp))
        OutlinedTextField(
            value = tgRelayUrlInput,
            onValueChange = onTgRelayInputChange,
            singleLine = true,
            placeholder = {
                Text(
                    "wss://... или cfproxy://домен (опционально для DC1/3/5)",
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.5.sp,
                    color = ZeroDpiColors.Muted,
                )
            },
            modifier = Modifier.fillMaxWidth(),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = ZeroDpiColors.Accent,
                unfocusedBorderColor = ZeroDpiColors.Grid,
                focusedContainerColor = ZeroDpiColors.Inset,
                unfocusedContainerColor = ZeroDpiColors.Inset,
                focusedTextColor = ZeroDpiColors.Accent,
                unfocusedTextColor = ZeroDpiColors.Accent,
            ),
        )
        Spacer(modifier = Modifier.height(7.dp))
        TacticalButton(
            text = "Сохранить WSS-релей",
            onClick = onSaveTgRelay,
            enabled = tgProxyEnabled,
            modifier = Modifier.fillMaxWidth(),
        )
    }

    ZeroDpiBlock(modifier = Modifier.clickable { onGoToProbe() }) {
        SectionHeader(title = "03 // АВТОПОДБОР", rightText = "ПРОВЕРКА ЛИНИИ")
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("Подобрать обход под текущую сеть", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = ZeroDpiColors.Text)
                Text(
                    statusMessage,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    color = ZeroDpiColors.Muted,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Spacer(modifier = Modifier.width(10.dp))
            Text("→", fontFamily = FontFamily.Monospace, fontSize = 16.sp, fontWeight = FontWeight.Bold, color = ZeroDpiColors.Accent)
        }
    }

    ZeroDpiBlock {
        SectionHeader(
            title = "04 // ДИАГНОСТИКА И ЛОГИ",
            rightText = if (showDiagnostics) "СКРЫТЬ" else "ОТКРЫТЬ",
            rightColor = ZeroDpiColors.Accent,
        )
        TacticalButton(
            text = if (showDiagnostics) "Скрыть диагностику" else "Открыть диагностику и логи",
            onClick = onToggleDiagnostics,
            modifier = Modifier.fillMaxWidth(),
        )
        if (showDiagnostics) {
            Spacer(modifier = Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                MetricTile("CONN", diagnostics.stats.connectionsTotal.toString(), ZeroDpiColors.Text, Modifier.weight(1f))
                MetricTile("DoH", diagnostics.stats.dohQueries.toString(), ZeroDpiColors.Accent, Modifier.weight(1f))
                MetricTile(
                    "DC2/4",
                    if (diagnostics.stats.dc24Healthy) "OK" else "WAIT",
                    if (diagnostics.stats.dc24Healthy) ZeroDpiColors.OkText else ZeroDpiColors.Muted,
                    Modifier.weight(1f),
                )
            }
            Spacer(modifier = Modifier.height(8.dp))
            val logText = if (diagnostics.logs.isEmpty()) {
                "Логи ядра пока пусты — запустите обход или автоподбор."
            } else {
                diagnostics.logs.takeLast(60).joinToString("\n")
            }
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 200.dp)
                    .clip(RoundedCornerShape(2.dp))
                    .background(ZeroDpiColors.Inset)
                    .border(1.dp, ZeroDpiColors.Grid, RoundedCornerShape(2.dp))
                    .verticalScroll(rememberScrollState())
                    .padding(8.dp),
            ) {
                Text(
                    text = logText,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp,
                    color = ZeroDpiColors.Muted,
                )
            }
            Spacer(modifier = Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                TacticalButton(
                    text = "Обновить",
                    onClick = onRefreshDiagnostics,
                    modifier = Modifier.weight(1f),
                )
                TacticalButton(
                    text = "Копировать",
                    onClick = onCopyDiagnostics,
                    tone = ButtonTone.ACCENT,
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}

@Composable
private fun ProbeTabContent(
    probeDepth: ProbeDepth,
    probing: Boolean,
    candidates: List<MobileProbeCandidate>,
    selectedCandidateId: String?,
    lastReport: MobileProbeReport?,
    telegramDcs: List<TelegramDcStatus>,
    hubTopList: List<HubTopStrategy>,
    hubLoading: Boolean,
    hubError: String?,
    onChangeDepth: (ProbeDepth) -> Unit,
    onRunProbe: () -> Unit,
    onSelectCandidate: (MobileProbeCandidate) -> Unit,
    onFetchHubTop: () -> Unit,
    onApplyHubStrategy: (HubTopStrategy) -> Unit,
    onOpenHubTop: () -> Unit,
) {
    ZeroDpiBlock {
        SectionHeader(title = "01 // АВТОПОДБОР", rightText = "БЕЗ ROOT")
        SegmentedControl(
            items = ProbeDepth.entries,
            selected = probeDepth,
            labelOf = { it.label },
            onSelect = onChangeDepth,
        )
        Spacer(modifier = Modifier.height(10.dp))
        TacticalButton(
            text = if (probing) "Проверка стратегий..." else "Запустить автоподбор",
            onClick = onRunProbe,
            tone = ButtonTone.CTA,
            enabled = !probing,
            modifier = Modifier.fillMaxWidth(),
        )
        if (probing) {
            Spacer(modifier = Modifier.height(8.dp))
            LinearProgressIndicator(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(4.dp)
                    .clip(RoundedCornerShape(2.dp)),
                color = ZeroDpiColors.Accent,
                trackColor = ZeroDpiColors.Inset,
            )
        }
    }

    if (lastReport != null) {
        val winner = lastReport.bestCandidateId?.let { id ->
            lastReport.candidates.firstOrNull { it.id == id }
        }
        ZeroDpiBlock(
            borderColor = if (winner != null) Color(0x7322C55E) else Color(0x85EF4444),
        ) {
            SectionHeader(
                title = "02 // РЕЗУЛЬТАТ ПРОВЕРКИ",
                rightText = "${lastReport.targetsTested} ЦЕЛЕЙ",
                rightColor = if (winner != null) ZeroDpiColors.OkText else ZeroDpiColors.BadText,
            )
            if (winner != null) {
                Text(
                    "#1 ${winner.name} · ${winner.passed}/${winner.total} (${(winner.successRatio * 100).toInt()}%) · ${winner.avgLatencyMs} мс",
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.5.sp,
                    fontWeight = FontWeight.Bold,
                    color = ZeroDpiColors.OkText,
                )
            } else {
                Text(
                    lastReport.error ?: "Ни одна стратегия не прошла TLS-проверку",
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = ZeroDpiColors.BadText,
                )
            }
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                "Поколений: ${lastReport.generationsRun} · Проверено: ${lastReport.totalEvaluated}",
                fontFamily = FontFamily.Monospace,
                fontSize = 10.5.sp,
                color = ZeroDpiColors.Muted,
            )
            if (lastReport.bestDomainResults.isNotEmpty()) {
                Spacer(modifier = Modifier.height(8.dp))
                Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                    lastReport.bestDomainResults.forEach { dom ->
                        val (diagLabel, diagTone) = diagStatusLabelAndTone(dom)
                        TrafficLaneRow(
                            title = dom.host,
                            tag = diagLabel,
                            tone = diagTone,
                        )
                    }
                }
            }
        }
    }

    ZeroDpiBlock {
        SectionHeader(title = "03 // КАНДИДАТЫ", rightText = "ВСЕ (${candidates.size})")
        Column(verticalArrangement = Arrangement.spacedBy(7.dp)) {
            candidates.forEachIndexed { idx, cand ->
                val active = cand.id == selectedCandidateId
                val pct = if (cand.total > 0) {
                    "${cand.passed}/${cand.total} (${(cand.successRatio * 100).toInt()}%) · ${cand.avgLatencyMs} мс"
                } else {
                    "${cand.desyncKind} · split=${cand.splitChunkLen}"
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(3.dp))
                        .background(ZeroDpiColors.Inset)
                        .border(
                            1.dp,
                            if (active) Color(0x7322C55E) else ZeroDpiColors.Grid,
                            RoundedCornerShape(3.dp),
                        )
                        .clickable { onSelectCandidate(cand) }
                        .padding(horizontal = 10.dp, vertical = 9.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            "#${idx + 1} ${cand.name}",
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = ZeroDpiColors.Text,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            pct,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.5.sp,
                            color = ZeroDpiColors.Muted,
                        )
                        val branchSummary = formatBranchSummary(cand.branchPoliciesJson)
                        if (branchSummary != null) {
                            Text(
                                branchSummary,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 9.5.sp,
                                color = ZeroDpiColors.Accent,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    StatusChip(
                        text = if (active) "ПРИМЕНЁН" else "Выбрать",
                        tone = if (active) ChipTone.OK else ChipTone.NEUTRAL,
                    )
                }
            }
        }
    }

    ZeroDpiBlock {
        val online = telegramDcs.count { it.reachable }
        SectionHeader(
            title = "04 // TELEGRAM DC",
            rightText = "$online/${telegramDcs.size} ONLINE",
            rightColor = if (online == telegramDcs.size) ZeroDpiColors.OkText else ZeroDpiColors.Muted,
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            telegramDcs.take(5).forEach { dc ->
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(2.dp))
                        .background(ZeroDpiColors.Inset)
                        .border(
                            1.dp,
                            if (dc.reachable) Color(0x6622C55E) else ZeroDpiColors.Grid,
                            RoundedCornerShape(2.dp),
                        )
                        .padding(vertical = 6.dp, horizontal = 4.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Text(
                        "DC${dc.dc}",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Bold,
                        color = if (dc.reachable) ZeroDpiColors.OkText else ZeroDpiColors.Muted,
                    )
                    Text(
                        dc.latencyMs?.let { "${it}ms" } ?: "—",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 9.5.sp,
                        color = ZeroDpiColors.Muted,
                    )
                }
            }
        }
        Spacer(modifier = Modifier.height(8.dp))
    }

    ZeroDpiBlock {
        SectionHeader(
            title = "05 // ТОП С ZERODPI.SPACE",
            rightText = if (hubTopList.isNotEmpty()) "${hubTopList.size} ПРОФ." else "HUB",
            rightColor = ZeroDpiColors.Accent,
        )
        TacticalButton(
            text = if (hubLoading) "Загрузка с Hub…" else "Загрузить топ с zerodpi.space",
            onClick = onFetchHubTop,
            tone = ButtonTone.ACCENT,
            enabled = !hubLoading,
            modifier = Modifier.fillMaxWidth(),
        )
        if (!hubError.isNullOrBlank()) {
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = hubError,
                fontFamily = FontFamily.Monospace,
                fontSize = 10.5.sp,
                color = ZeroDpiColors.BadText,
            )
        }
        if (hubTopList.isNotEmpty()) {
            Spacer(modifier = Modifier.height(8.dp))
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                hubTopList.forEach { item ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(2.dp))
                            .background(ZeroDpiColors.Inset)
                            .border(1.dp, ZeroDpiColors.Grid, RoundedCornerShape(2.dp))
                            .clickable { onApplyHubStrategy(item) }
                            .padding(horizontal = 9.dp, vertical = 7.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "#${item.rank} ${item.name}",
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = ZeroDpiColors.Text,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = "${(item.score * 100).toInt()}% · ${item.medianLatencyMs}мс · отчётов: ${item.reportCount}",
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.sp,
                                color = ZeroDpiColors.Muted,
                            )
                        }
                        Spacer(modifier = Modifier.width(8.dp))
                        StatusChip(text = "Применить", tone = ChipTone.CTA)
                    }
                }
            }
        }
        Spacer(modifier = Modifier.height(8.dp))
        TacticalButton(
            text = "Открыть zerodpi.space в браузере",
            onClick = onOpenHubTop,
            modifier = Modifier.fillMaxWidth(),
        )
    }
}

@Composable
private fun RoutesTabContent(
    selectedMode: UiCompatMode,
    tgProxyEnabled: Boolean,
    vpnUriInput: String,
    savedVpnSummary: String,
    savedSubUrl: String,
    subNodes: List<SubscriptionNodeItem>,
    selectedSubNodeName: String,
    subLoading: Boolean,
    subPings: Map<String, Int?>,
    subPinging: Boolean,
    subPingProgress: String,
    sortSubByPing: Boolean,
    showVpnKeyEditor: Boolean,
    onToggleVpnKeyEditor: () -> Unit,
    onOpenVpnPicker: () -> Unit,
    onToggleSortSubByPing: () -> Unit,
    onPingVpnSub: () -> Unit,
    onSelectFastestSubNode: () -> Unit,
    exclusions: List<String>,
    showExclusions: Boolean,
    happExportPreview: String,
    customBypassDomains: List<String>,
    directDomains: List<String>,
    customVpnDomains: List<String>,
    installedApps: List<InstalledAppItem>,
    appsLoading: Boolean,
    appSearchQuery: String,
    onAppSearchQueryChange: (String) -> Unit,
    onAddCustomDomain: (DomainBucket, String) -> Unit,
    onRemoveCustomDomain: (DomainBucket, String) -> Unit,
    onTogglePackageExclusion: (String) -> Unit,
    onResetExclusionsToDefault: () -> Unit,
    onSelectMode: (UiCompatMode) -> Unit,
    onVpnUriInputChange: (String) -> Unit,
    onSaveVpnUri: () -> Unit,
    onRefreshVpnSub: () -> Unit,
    onSelectSubNode: (SubscriptionNodeItem) -> Unit,
    onClearVpnUri: () -> Unit,
    onExportHapp: () -> Unit,
    onToggleExclusions: () -> Unit,
) {
    val hasVpnKey = savedVpnSummary.isNotBlank()
    val hasSubscription = savedSubUrl.isNotBlank()

    SegmentedControl(
        items = UiCompatMode.entries,
        selected = selectedMode,
        labelOf = { it.shortLabel },
        onSelect = onSelectMode,
    )
    Text(
        text = selectedMode.subtitle,
        fontFamily = FontFamily.Monospace,
        fontSize = 10.sp,
        color = ZeroDpiColors.Muted,
    )

    ZeroDpiBlock {
        SectionHeader(title = "01 // КАРТА ТРАФИКА", rightText = selectedMode.shortLabel)
        Column(verticalArrangement = Arrangement.spacedBy(7.dp)) {
            TrafficLaneRow("Банки РФ, Госуслуги, игры", "DIRECT", ChipTone.OK)
            TrafficLaneRow(
                "YouTube, Discord, web",
                when (selectedMode) {
                    UiCompatMode.MODE_A -> "SOCKS SPLIT"
                    UiCompatMode.MODE_B -> "TUN FAKE-TTL"
                    UiCompatMode.MODE_C -> "HAPP CHAIN"
                },
                ChipTone.ACCENT,
            )
            TrafficLaneRow(
                "Telegram чаты и медиа",
                when {
                    !tgProxyEnabled -> "ВЫКЛ"
                    selectedMode == UiCompatMode.MODE_C -> "TG-WS ROUTE"
                    else -> "MTPROTO WS"
                },
                if (tgProxyEnabled) ChipTone.CTA else ChipTone.NEUTRAL,
            )
            TrafficLaneRow(
                "IpBlocked (needs_tunnel)",
                when (selectedMode) {
                    UiCompatMode.MODE_C -> if (hasVpnKey) "VLESS / VPN" else "HAPP VPN"
                    UiCompatMode.MODE_B -> if (hasVpnKey) "VPN + ROUTE" else "DIRECT / КЛЮЧ"
                    UiCompatMode.MODE_A -> if (hasVpnKey) "КЛЮЧ ГОТОВ" else "ТОЛЬКО КЛЮЧ"
                },
                when {
                    hasVpnKey -> ChipTone.OK
                    selectedMode == UiCompatMode.MODE_C -> ChipTone.WARN
                    else -> ChipTone.NEUTRAL
                },
            )
        }
    }

    ZeroDpiBlock(
        borderColor = if (hasVpnKey) Color(0x7322C55E) else ZeroDpiColors.Grid,
    ) {
        SectionHeader(
            title = if (hasSubscription) "02 // ЛИЧНАЯ ПОДПИСКА" else "02 // ЛИЧНЫЙ VPN-КЛЮЧ",
            rightText = when {
                subLoading -> "ЗАГРУЗКА…"
                hasVpnKey -> "ГОТОВ"
                else -> "NEEDS_TUNNEL"
            },
            rightColor = if (hasVpnKey) ZeroDpiColors.OkText else ZeroDpiColors.Muted,
        )
        if (hasSubscription) {
            val activeNode = subNodes.firstOrNull {
                it.name.equals(selectedSubNodeName, ignoreCase = true)
            }
            val activePingTested = activeNode != null && subPings.containsKey(activeNode.uri)
            val activePingMs = activeNode?.let { subPings[it.uri] }
            val (activePingText, activePingColor) = when {
                activePingMs != null && activePingMs < 120 -> "${activePingMs} ms" to ZeroDpiColors.OkText
                activePingMs != null && activePingMs < 300 -> "${activePingMs} ms" to ZeroDpiColors.WarnText
                activePingMs != null -> "${activePingMs} ms" to ZeroDpiColors.BadText
                activePingTested -> "таймаут" to ZeroDpiColors.BadText
                else -> "" to ZeroDpiColors.Muted
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(3.dp))
                    .background(ZeroDpiColors.Inset)
                    .border(1.dp, ZeroDpiColors.Accent, RoundedCornerShape(3.dp))
                    .clickable(enabled = !subLoading) {
                        if (subNodes.isNotEmpty()) {
                            onOpenVpnPicker()
                        } else {
                            onRefreshVpnSub()
                        }
                    }
                    .padding(horizontal = 11.dp, vertical = 9.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = activeNode?.name ?: selectedSubNodeName.ifBlank { "Сервер подписки" },
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold,
                        color = ZeroDpiColors.Accent,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = if (subNodes.isNotEmpty()) {
                            "Нажмите, чтобы выбрать из ${subNodes.size} серверов ›"
                        } else {
                            "Нажмите «↻ Обновить» для загрузки серверов"
                        },
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.sp,
                        color = ZeroDpiColors.Muted,
                    )
                }
                if (activePingText.isNotEmpty()) {
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = activePingText,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.Bold,
                        color = activePingColor,
                    )
                }
            }
            Spacer(modifier = Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                TacticalButton(
                    text = if (subPinging) "Пинг $subPingProgress" else "⚡ Пинг",
                    onClick = onPingVpnSub,
                    tone = ButtonTone.ACCENT,
                    enabled = !subLoading && !subPinging && subNodes.isNotEmpty(),
                    modifier = Modifier.weight(1f),
                )
                TacticalButton(
                    text = if (subLoading) "Обновл…" else "↻ Обновить",
                    onClick = onRefreshVpnSub,
                    enabled = !subLoading && !subPinging,
                    modifier = Modifier.weight(1f),
                )
                TacticalButton(
                    text = "Удалить",
                    onClick = onClearVpnUri,
                    tone = ButtonTone.STOP,
                    enabled = !subLoading && !subPinging,
                    modifier = Modifier.weight(0.95f),
                )
            }
            Spacer(modifier = Modifier.height(7.dp))
            TacticalButton(
                text = if (showVpnKeyEditor) "Скрыть ввод ключа" else "+ Заменить подписку / ключ",
                onClick = onToggleVpnKeyEditor,
                enabled = !subLoading && !subPinging,
                modifier = Modifier.fillMaxWidth(),
            )
        } else if (hasVpnKey) {
            Text(
                savedVpnSummary,
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(2.dp))
                    .background(ZeroDpiColors.Inset)
                    .border(1.dp, Color(0x7322C55E), RoundedCornerShape(2.dp))
                    .padding(horizontal = 9.dp, vertical = 7.dp),
                fontFamily = FontFamily.Monospace,
                fontSize = 11.sp,
                color = ZeroDpiColors.OkText,
            )
            Spacer(modifier = Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                TacticalButton(
                    text = "Удалить ключ",
                    onClick = onClearVpnUri,
                    tone = ButtonTone.STOP,
                    enabled = !subLoading,
                    modifier = Modifier.weight(1f),
                )
                TacticalButton(
                    text = if (showVpnKeyEditor) "Скрыть" else "+ Заменить",
                    onClick = onToggleVpnKeyEditor,
                    enabled = !subLoading,
                    modifier = Modifier.weight(1f),
                )
            }
        }
        if (!hasVpnKey || showVpnKeyEditor) {
            if (hasVpnKey) {
                Spacer(modifier = Modifier.height(8.dp))
            }
            OutlinedTextField(
                value = vpnUriInput,
                onValueChange = onVpnUriInputChange,
                placeholder = {
                    Text(
                        "https://sub... / vless:// / trojan:// / hy2:// / ss:// / wg://",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        color = ZeroDpiColors.Muted,
                    )
                },
                modifier = Modifier.fillMaxWidth(),
                maxLines = 2,
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = ZeroDpiColors.Accent,
                    unfocusedBorderColor = ZeroDpiColors.Grid,
                    focusedContainerColor = ZeroDpiColors.Inset,
                    unfocusedContainerColor = ZeroDpiColors.Inset,
                    focusedTextColor = ZeroDpiColors.Accent,
                    unfocusedTextColor = ZeroDpiColors.Accent,
                ),
            )
            Spacer(modifier = Modifier.height(8.dp))
            TacticalButton(
                text = if (subLoading) "Загрузка…" else "Сохранить",
                onClick = onSaveVpnUri,
                tone = ButtonTone.CTA,
                enabled = !subLoading && !subPinging,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }

    var domainInput by remember { mutableStateOf("") }
    var activeBucketName by rememberSaveable { mutableStateOf(DomainBucket.BYPASS.name) }
    val activeBucket = DomainBucket.entries.firstOrNull { it.name == activeBucketName } ?: DomainBucket.BYPASS
    val activeDomains = when (activeBucket) {
        DomainBucket.BYPASS -> customBypassDomains
        DomainBucket.DIRECT -> directDomains
        DomainBucket.VPN -> customVpnDomains
    }

    ZeroDpiBlock {
        SectionHeader(
            title = "03A // СВОИ ДОМЕНЫ",
            rightText = "${customBypassDomains.size + directDomains.size + customVpnDomains.size} ПРАВ.",
            rightColor = ZeroDpiColors.Accent,
        )
        SegmentedControl(
            items = DomainBucket.entries,
            selected = activeBucket,
            labelOf = { it.label },
            onSelect = { activeBucketName = it.name },
        )
        Spacer(modifier = Modifier.height(6.dp))
        Text(
            text = activeBucket.hint,
            fontFamily = FontFamily.Monospace,
            fontSize = 10.sp,
            color = ZeroDpiColors.Muted,
        )
        Spacer(modifier = Modifier.height(8.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            OutlinedTextField(
                value = domainInput,
                onValueChange = { domainInput = it },
                singleLine = true,
                placeholder = {
                    Text(
                        "например, discord.com",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        color = ZeroDpiColors.Muted,
                    )
                },
                modifier = Modifier.weight(1f),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = ZeroDpiColors.Accent,
                    unfocusedBorderColor = ZeroDpiColors.Grid,
                    focusedContainerColor = ZeroDpiColors.Inset,
                    unfocusedContainerColor = ZeroDpiColors.Inset,
                    focusedTextColor = ZeroDpiColors.Accent,
                    unfocusedTextColor = ZeroDpiColors.Accent,
                ),
            )
            TacticalButton(
                text = "Добавить",
                onClick = {
                    if (domainInput.isNotBlank()) {
                        onAddCustomDomain(activeBucket, domainInput)
                        domainInput = ""
                    }
                },
                tone = ButtonTone.CTA,
            )
        }
        if (activeDomains.isNotEmpty()) {
            Spacer(modifier = Modifier.height(8.dp))
            Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                activeDomains.forEach { host ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(2.dp))
                            .background(ZeroDpiColors.Inset)
                            .border(1.dp, ZeroDpiColors.Grid, RoundedCornerShape(2.dp))
                            .padding(horizontal = 9.dp, vertical = 6.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = host,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            color = ZeroDpiColors.Text,
                            modifier = Modifier.weight(1f),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "✕",
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Bold,
                            color = ZeroDpiColors.BadText,
                            modifier = Modifier
                                .clickable { onRemoveCustomDomain(activeBucket, host) }
                                .padding(horizontal = 6.dp, vertical = 2.dp),
                        )
                    }
                }
            }
        }
    }

    ZeroDpiBlock {
        SectionHeader(title = "03 // HAPP / SING-BOX", rightText = "READY", rightColor = ZeroDpiColors.OkText)
        Text(
            selectedMode.subtitle,
            fontSize = 12.sp,
            color = ZeroDpiColors.Muted,
        )
        Spacer(modifier = Modifier.height(10.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            TacticalButton(
                text = "Экспорт JSON",
                onClick = onExportHapp,
                tone = ButtonTone.CTA,
                modifier = Modifier.weight(1f),
            )
            TacticalButton(
                text = "Приложения (${exclusions.size})",
                onClick = onToggleExclusions,
                modifier = Modifier.weight(1f),
            )
        }
        if (showExclusions) {
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "Отмеченные приложения идут напрямую (мимо TUN VPN в Mode B):",
                fontFamily = FontFamily.Monospace,
                fontSize = 10.sp,
                color = ZeroDpiColors.Muted,
            )
            Spacer(modifier = Modifier.height(6.dp))
            OutlinedTextField(
                value = appSearchQuery,
                onValueChange = onAppSearchQueryChange,
                singleLine = true,
                placeholder = {
                    Text(
                        "Поиск приложения или пакета...",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        color = ZeroDpiColors.Muted,
                    )
                },
                modifier = Modifier.fillMaxWidth(),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = ZeroDpiColors.Accent,
                    unfocusedBorderColor = ZeroDpiColors.Grid,
                    focusedContainerColor = ZeroDpiColors.Inset,
                    unfocusedContainerColor = ZeroDpiColors.Inset,
                    focusedTextColor = ZeroDpiColors.Accent,
                    unfocusedTextColor = ZeroDpiColors.Accent,
                ),
            )
            Spacer(modifier = Modifier.height(6.dp))
            if (appsLoading) {
                Text(
                    "Загрузка списка установленных приложений…",
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.5.sp,
                    color = ZeroDpiColors.Muted,
                )
            } else {
                val query = appSearchQuery.trim().lowercase()
                val exclusionSet = exclusions.toSet()
                val extraUnlisted = exclusions
                    .filter { pkg -> installedApps.none { it.packageName == pkg } }
                    .map { InstalledAppItem(label = it, packageName = it) }
                val combined = (installedApps + extraUnlisted)
                    .filter {
                        query.isEmpty() ||
                            it.label.lowercase().contains(query) ||
                            it.packageName.lowercase().contains(query)
                    }
                    .sortedWith(
                        compareByDescending<InstalledAppItem> { exclusionSet.contains(it.packageName) }
                            .thenBy { it.label.lowercase() },
                    )
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 260.dp)
                        .clip(RoundedCornerShape(2.dp))
                        .background(ZeroDpiColors.Inset)
                        .border(1.dp, ZeroDpiColors.Grid, RoundedCornerShape(2.dp))
                        .verticalScroll(rememberScrollState())
                        .padding(4.dp),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    combined.take(80).forEach { app ->
                        val checked = exclusionSet.contains(app.packageName)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onTogglePackageExclusion(app.packageName) }
                                .padding(horizontal = 4.dp, vertical = 2.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Checkbox(
                                checked = checked,
                                onCheckedChange = { onTogglePackageExclusion(app.packageName) },
                                colors = CheckboxDefaults.colors(
                                    checkedColor = ZeroDpiColors.Accent,
                                    uncheckedColor = ZeroDpiColors.Muted,
                                    checkmarkColor = Color(0xFF06141B),
                                ),
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = app.label,
                                    fontSize = 11.5.sp,
                                    fontWeight = FontWeight.Medium,
                                    color = ZeroDpiColors.Text,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = app.packageName,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 9.5.sp,
                                    color = ZeroDpiColors.Muted,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }
                }
                Spacer(modifier = Modifier.height(6.dp))
                TacticalButton(
                    text = "Сбросить исключения по умолчанию",
                    onClick = onResetExclusionsToDefault,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }
        if (happExportPreview.isNotBlank()) {
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                happExportPreview,
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(2.dp))
                    .background(ZeroDpiColors.Inset)
                    .border(1.dp, ZeroDpiColors.Grid, RoundedCornerShape(2.dp))
                    .padding(8.dp),
                fontFamily = FontFamily.Monospace,
                fontSize = 10.sp,
                color = ZeroDpiColors.Accent,
            )
        }
    }

    ZeroDpiBlock {
        SectionHeader(title = "04 // БАНКОВСКИЙ ЩИТ", rightText = "LOCK", rightColor = ZeroDpiColors.OkText)
        Text(
            "Сбер, Т-Банк, ВТБ, Госуслуги и игры всегда идут напрямую и защищены от вмешательства.",
            fontSize = 12.sp,
            color = ZeroDpiColors.Muted,
        )
    }
}

@Composable
private fun SyncTabContent(
    syncInput: String,
    importedSync: ImportedSyncSummary?,
    onSyncInputChange: (String) -> Unit,
    onLaunchScanner: () -> Unit,
    onPasteClipboard: () -> Unit,
    onImportBundle: () -> Unit,
    onApplyAndSwitchToDeck: () -> Unit,
) {
    ZeroDpiBlock {
        SectionHeader(
            title = "01 // СИНХРОНИЗАЦИЯ С ПК",
            rightText = importedSync?.formatLabel ?: "ZDPI-QR1",
        )
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(3.dp))
                .background(ZeroDpiColors.Inset)
                .border(1.dp, ZeroDpiColors.Grid, RoundedCornerShape(3.dp))
                .clickable { onLaunchScanner() }
                .padding(vertical = 14.dp, horizontal = 12.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Box(
                modifier = Modifier.size(68.dp),
                contentAlignment = Alignment.Center,
            ) {
                Canvas(modifier = Modifier.fillMaxSize()) {
                    val cx = size.width / 2f
                    val cy = size.height / 2f
                    val half = 28.dp.toPx()
                    val arm = 12.dp.toPx()
                    val sw = 2.dp.toPx()
                    drawLine(ZeroDpiColors.Accent, Offset(cx - half, cy - half), Offset(cx - half + arm, cy - half), sw)
                    drawLine(ZeroDpiColors.Accent, Offset(cx - half, cy - half), Offset(cx - half, cy - half + arm), sw)
                    drawLine(ZeroDpiColors.Accent, Offset(cx + half, cy - half), Offset(cx + half - arm, cy - half), sw)
                    drawLine(ZeroDpiColors.Accent, Offset(cx + half, cy - half), Offset(cx + half, cy - half + arm), sw)
                    drawLine(ZeroDpiColors.Accent, Offset(cx - half, cy + half), Offset(cx - half + arm, cy + half), sw)
                    drawLine(ZeroDpiColors.Accent, Offset(cx - half, cy + half), Offset(cx - half, cy + half - arm), sw)
                    drawLine(ZeroDpiColors.Accent, Offset(cx + half, cy + half), Offset(cx + half - arm, cy + half), sw)
                    drawLine(ZeroDpiColors.Accent, Offset(cx + half, cy + half), Offset(cx + half, cy + half - arm), sw)
                    drawLine(ZeroDpiColors.Accent, Offset(cx - 20.dp.toPx(), cy), Offset(cx + 20.dp.toPx(), cy), sw)
                }
            }
            Spacer(modifier = Modifier.height(10.dp))
            Text(
                text = "Нажмите, чтобы открыть камеру",
                fontFamily = FontFamily.Monospace,
                fontSize = 11.5.sp,
                fontWeight = FontWeight.SemiBold,
                color = ZeroDpiColors.Text,
                textAlign = TextAlign.Center,
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = "Форматы: zdpi-qr1 / zdpi-sync1 / zdpi1",
                fontFamily = FontFamily.Monospace,
                fontSize = 10.sp,
                color = ZeroDpiColors.Muted,
                textAlign = TextAlign.Center,
            )
        }
        Spacer(modifier = Modifier.height(10.dp))
        TacticalButton(
            text = "Сканировать QR камерой",
            onClick = onLaunchScanner,
            tone = ButtonTone.CTA,
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(modifier = Modifier.height(10.dp))
        OutlinedTextField(
            value = syncInput,
            onValueChange = onSyncInputChange,
            placeholder = {
                Text(
                    "zdpi-qr1:... / zdpi-sync1:... / zdpi1:...",
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    color = ZeroDpiColors.Muted,
                )
            },
            modifier = Modifier.fillMaxWidth(),
            maxLines = 3,
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = ZeroDpiColors.Accent,
                unfocusedBorderColor = ZeroDpiColors.Grid,
                focusedContainerColor = ZeroDpiColors.Inset,
                unfocusedContainerColor = ZeroDpiColors.Inset,
                focusedTextColor = ZeroDpiColors.Accent,
                unfocusedTextColor = ZeroDpiColors.Accent,
            ),
        )
        Spacer(modifier = Modifier.height(10.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            TacticalButton(text = "Вставить", onClick = onPasteClipboard, modifier = Modifier.weight(1f))
            TacticalButton(text = "Проверить код", onClick = onImportBundle, tone = ButtonTone.ACCENT, modifier = Modifier.weight(1f))
        }
    }

    ZeroDpiBlock(
        borderColor = if (importedSync != null) Color(0x7322C55E) else ZeroDpiColors.Grid,
    ) {
        SectionHeader(
            title = "02 // ПРОВЕРЕННЫЙ ПРОФИЛЬ",
            rightText = if (importedSync != null) "SHA-256 OK" else "ОЖИДАЕТ",
            rightColor = if (importedSync != null) ZeroDpiColors.OkText else ZeroDpiColors.Muted,
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            MetricTile("СТРАТЕГИЯ", importedSync?.strategyName ?: "не загружена", ZeroDpiColors.Text, Modifier.weight(1f))
            MetricTile("ДОМЕНЫ", "${importedSync?.needsTunnelCount ?: 0} целей", ZeroDpiColors.Text, Modifier.weight(1f))
        }
        Spacer(modifier = Modifier.height(8.dp))
        val techLabel = if (importedSync != null) {
            val baseKind = importedSync.desyncKind ?: "tls_record_split"
            if (importedSync.fakeTtl != null) {
                "$baseKind · TTL=${importedSync.fakeTtl}"
            } else {
                "$baseKind · -s${importedSync.splitChunkLen ?: 2}"
            }
        } else {
            "—"
        }
        val branchLabel = if (importedSync != null) {
            when (importedSync.branchCount) {
                0 -> "1 общая"
                1 -> "1 ветка"
                2, 3 -> "${importedSync.branchCount} ветки"
                else -> "${importedSync.branchCount} веток"
            }
        } else {
            "—"
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            MetricTile("ТЕХНИКА", techLabel, ZeroDpiColors.Accent, Modifier.weight(1f))
            MetricTile("ВЕТКИ", branchLabel, ZeroDpiColors.Text, Modifier.weight(1f))
        }
        Spacer(modifier = Modifier.height(8.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            MetricTile("ПРИВАТНОСТЬ", "Секреты скрыты", ZeroDpiColors.OkText, Modifier.weight(1f))
            MetricTile("ФОРМАТ", importedSync?.formatLabel ?: "ZDPI-QR1", ZeroDpiColors.Accent, Modifier.weight(1f))
        }
        Spacer(modifier = Modifier.height(10.dp))
        TacticalButton(
            text = "Применить профиль",
            onClick = onApplyAndSwitchToDeck,
            tone = ButtonTone.CTA,
            modifier = Modifier.fillMaxWidth(),
        )
    }
}

@Composable
private fun MetricTile(label: String, value: String, valueColor: Color, modifier: Modifier = Modifier) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(2.dp))
            .background(ZeroDpiColors.Inset)
            .border(1.dp, ZeroDpiColors.Grid, RoundedCornerShape(2.dp))
            .padding(horizontal = 6.dp, vertical = 7.dp),
    ) {
        Text(
            text = label,
            fontFamily = FontFamily.Monospace,
            fontSize = 9.5.sp,
            color = ZeroDpiColors.Muted,
            maxLines = 1,
        )
        Spacer(modifier = Modifier.height(2.dp))
        Text(
            text = value,
            fontFamily = FontFamily.Monospace,
            fontSize = 11.sp,
            fontWeight = FontWeight.Bold,
            color = valueColor,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun TrafficLaneRow(title: String, tag: String, tone: ChipTone) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(3.dp))
            .background(ZeroDpiColors.Inset)
            .border(1.dp, ZeroDpiColors.Grid, RoundedCornerShape(3.dp))
            .padding(horizontal = 10.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = title,
            fontSize = 12.sp,
            fontWeight = FontWeight.Medium,
            color = ZeroDpiColors.Text,
            modifier = Modifier.weight(1f),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        Spacer(modifier = Modifier.width(8.dp))
        StatusChip(text = tag, tone = tone)
    }
}

private fun formatBytes(bytes: Long): String {
    if (bytes < 1024L) return "$bytes Б"
    val kb = bytes / 1024.0
    if (kb < 1024.0) return "${"%.1f".format(kb)} КБ"
    val mb = kb / 1024.0
    return "${"%.1f".format(mb)} МБ"
}

private fun copyToClipboard(context: Context, label: String, text: String) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
    clipboard?.setPrimaryClip(ClipData.newPlainText(label, text))
}

@Composable
private fun VpnServerPickerSheet(
    subNodes: List<SubscriptionNodeItem>,
    selectedSubNodeName: String,
    subLoading: Boolean,
    subPings: Map<String, Int?>,
    subPinging: Boolean,
    subPingProgress: String,
    sortSubByPing: Boolean,
    selectedGroup: String,
    onSelectGroup: (String) -> Unit,
    onToggleSortByPing: () -> Unit,
    onPingVpnSub: () -> Unit,
    onRefreshVpnSub: () -> Unit,
    onSelectFastest: () -> Unit,
    onSelectNode: (SubscriptionNodeItem) -> Unit,
    onDeleteSubscription: () -> Unit,
    onDismiss: () -> Unit,
) {
    var search by remember { mutableStateOf("") }
    val chips = remember(subNodes) { buildAndroidFilterChips(subNodes) }
    val okRtts = remember(subPings) { subPings.values.filterNotNull() }
    val hasAnyPing = okRtts.isNotEmpty()
    val q = search.trim().lowercase()
    val filteredNodes = remember(subNodes, subPings, sortSubByPing, selectedGroup, q) {
        val base = subNodes.filter { n ->
            val groupOk = selectedGroup.isEmpty() ||
                classifyAndroidNodeGroup(n.name)?.first == selectedGroup
            val qOk = q.isEmpty() ||
                n.name.lowercase().contains(q) ||
                n.protocol.lowercase().contains(q)
            groupOk && qOk
        }
        if (sortSubByPing) {
            base.sortedWith(
                compareBy<SubscriptionNodeItem>(
                    { node ->
                        val tested = subPings.containsKey(node.uri)
                        val ms = subPings[node.uri]
                        when {
                            ms != null -> 0
                            !tested -> 1
                            else -> 2
                        }
                    },
                    { node -> subPings[node.uri] ?: Int.MAX_VALUE },
                ),
            )
        } else {
            base
        }
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Color(0xB804070C))
                .clickable(onClick = onDismiss),
            contentAlignment = Alignment.BottomCenter,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .fillMaxHeight(0.86f)
                    .clip(RoundedCornerShape(topStart = 16.dp, topEnd = 16.dp))
                    .background(ZeroDpiColors.Panel)
                    .border(
                        1.5.dp,
                        ZeroDpiColors.Accent,
                        RoundedCornerShape(topStart = 16.dp, topEnd = 16.dp),
                    )
                    .clickable(enabled = false) {}
                    .navigationBarsPadding()
                    .padding(horizontal = 14.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Box(
                    modifier = Modifier
                        .width(44.dp)
                        .height(4.dp)
                        .clip(RoundedCornerShape(99.dp))
                        .background(ZeroDpiColors.Grid)
                        .align(Alignment.CenterHorizontally),
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "СЕРВЕРЫ ПОДПИСКИ (${subNodes.size})",
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.Bold,
                            color = ZeroDpiColors.Accent,
                        )
                        val bestMs = okRtts.minOrNull()
                        Text(
                            text = if (bestMs != null) {
                                "${okRtts.size} доступно · лучший $bestMs ms"
                            } else {
                                "Нажмите «⚡ Пинг» для проверки скорости"
                            },
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.sp,
                            color = if (bestMs != null) ZeroDpiColors.OkText else ZeroDpiColors.Muted,
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        TacticalButton(
                            text = "Удалить",
                            onClick = onDeleteSubscription,
                            tone = ButtonTone.STOP,
                            enabled = !subLoading && !subPinging,
                        )
                        TacticalButton(
                            text = "✕",
                            onClick = onDismiss,
                        )
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    TacticalButton(
                        text = if (subPinging) "Пинг $subPingProgress" else "⚡ Пинг",
                        onClick = onPingVpnSub,
                        tone = ButtonTone.ACCENT,
                        enabled = !subLoading && !subPinging && subNodes.isNotEmpty(),
                        modifier = Modifier.weight(1f),
                    )
                    TacticalButton(
                        text = "⚡ Лучший",
                        onClick = onSelectFastest,
                        tone = ButtonTone.CTA,
                        enabled = hasAnyPing && !subPinging,
                        modifier = Modifier.weight(1f),
                    )
                    TacticalButton(
                        text = if (subLoading) "Обн…" else "↻ Обнов.",
                        onClick = onRefreshVpnSub,
                        enabled = !subLoading && !subPinging,
                        modifier = Modifier.weight(0.95f),
                    )
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    chips.forEach { (key, label, cnt) ->
                        val active = selectedGroup == key
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(3.dp))
                                .background(if (active) Color(0x2422D3EE) else ZeroDpiColors.Inset)
                                .border(
                                    1.dp,
                                    if (active) ZeroDpiColors.Accent else ZeroDpiColors.Grid,
                                    RoundedCornerShape(3.dp),
                                )
                                .clickable { onSelectGroup(key) }
                                .padding(horizontal = 9.dp, vertical = 5.dp),
                        ) {
                            Text(
                                text = "$label ($cnt)",
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.5.sp,
                                fontWeight = if (active) FontWeight.Bold else FontWeight.Medium,
                                color = if (active) ZeroDpiColors.Accent else ZeroDpiColors.Muted,
                            )
                        }
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    OutlinedTextField(
                        value = search,
                        onValueChange = { search = it },
                        singleLine = true,
                        placeholder = {
                            Text(
                                "Поиск сервера...",
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                color = ZeroDpiColors.Muted,
                            )
                        },
                        modifier = Modifier.weight(1f),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = ZeroDpiColors.Accent,
                            unfocusedBorderColor = ZeroDpiColors.Grid,
                            focusedContainerColor = ZeroDpiColors.Inset,
                            unfocusedContainerColor = ZeroDpiColors.Inset,
                            focusedTextColor = ZeroDpiColors.Accent,
                            unfocusedTextColor = ZeroDpiColors.Accent,
                        ),
                    )
                    TacticalButton(
                        text = if (sortSubByPing) "По пингу ↓" else "По списку",
                        onClick = onToggleSortByPing,
                        tone = if (sortSubByPing) ButtonTone.ACCENT else ButtonTone.NEUTRAL,
                    )
                }
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f)
                        .clip(RoundedCornerShape(4.dp))
                        .background(ZeroDpiColors.Inset)
                        .border(1.dp, ZeroDpiColors.Grid, RoundedCornerShape(4.dp))
                        .padding(6.dp),
                    verticalArrangement = Arrangement.spacedBy(5.dp),
                ) {
                    if (filteredNodes.isEmpty()) {
                        item {
                            Text(
                                text = "Серверы по фильтру не найдены",
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                color = ZeroDpiColors.Muted,
                                modifier = Modifier.padding(10.dp),
                            )
                        }
                    } else {
                        items(filteredNodes, key = { "${it.name}|${it.uri}" }) { node ->
                            val isSelected = node.name.equals(selectedSubNodeName, ignoreCase = true)
                            val pingTested = subPings.containsKey(node.uri)
                            val pingMs = subPings[node.uri]
                            val (pingText, pingColor) = when {
                                pingMs != null && pingMs < 120 -> "${pingMs} ms" to ZeroDpiColors.OkText
                                pingMs != null && pingMs < 300 -> "${pingMs} ms" to ZeroDpiColors.WarnText
                                pingMs != null -> "${pingMs} ms" to ZeroDpiColors.BadText
                                pingTested -> "таймаут" to ZeroDpiColors.BadText
                                else -> "—" to ZeroDpiColors.Muted
                            }
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(3.dp))
                                    .background(if (isSelected) Color(0x2222D3EE) else ZeroDpiColors.Panel)
                                    .border(
                                        1.dp,
                                        if (isSelected) ZeroDpiColors.Accent else ZeroDpiColors.Grid,
                                        RoundedCornerShape(3.dp),
                                    )
                                    .clickable { onSelectNode(node) }
                                    .padding(horizontal = 10.dp, vertical = 8.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = node.name,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.5.sp,
                                        fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
                                        color = if (isSelected) ZeroDpiColors.Accent else ZeroDpiColors.Text,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    Text(
                                        text = node.protocol.uppercase(),
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 9.5.sp,
                                        color = if (isSelected) ZeroDpiColors.OkText else ZeroDpiColors.Muted,
                                    )
                                }
                                Spacer(modifier = Modifier.width(8.dp))
                                Text(
                                    text = pingText,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = pingColor,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
