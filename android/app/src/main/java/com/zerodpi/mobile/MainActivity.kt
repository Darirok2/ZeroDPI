package com.zerodpi.mobile

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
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
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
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
import androidx.core.content.ContextCompat
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URL
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.net.ssl.HttpsURLConnection

private const val DEFAULT_MTPROTO_LINK =
    "tg://proxy?server=127.0.0.1&port=1080&secret=dd7a65726f6470697467777370726f7879"

private data class SubscriptionNodeItem(
    val name: String,
    val uri: String,
    val protocol: String,
    val summary: String,
)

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

private fun fetchSubscriptionHttpsSsrfSafe(rawUrl: String): Pair<String, String?> {
    var currentUrl = rawUrl.trim()
    val maxRedirects = 3
    val maxBodyBytes = 1_048_576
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
            connectTimeout = 10_000
            readTimeout = 10_000
            requestMethod = "GET"
            setRequestProperty("User-Agent", "Happ/1.0")
            setRequestProperty("Accept", "text/plain, application/json, */*")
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
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code при загрузке подписки")
            }
            val title = decodeProfileTitle(conn.getHeaderField("Profile-Title"))
            val body = conn.inputStream.use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(8192)
                var total = 0
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    total += n
                    if (total > maxBodyBytes) {
                        throw IllegalStateException("Подписка превышает лимит 1 МБ")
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
                    .put("summary", node.summary),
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
        shortLabel = "Mode B · скоро",
        title = "Mode B · скоро (TUN)",
        subtitle = "Системный TUN-движок временно отключён — используйте Mode A или Mode C (Happ)",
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
    val tgProxyEnabled: Boolean? = null,
    val formatLabel: String = "ZDPI-QR1",
)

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
    val splitLen = prefs.getInt("imported_sync_split_len", 0).takeIf { it > 0 }
    val fakeTtl = prefs.getInt("imported_sync_fake_ttl", 0).takeIf { it > 0 }
    val format = prefs.getString("imported_sync_format", "ZDPI-QR1").orEmpty().ifBlank { "ZDPI-QR1" }
    return ImportedSyncSummary(
        strategyName = name,
        shareCode = code,
        needsTunnel = needsTunnel,
        needsTunnelCount = needsTunnel.size,
        splitChunkLen = splitLen,
        fakeTtl = fakeTtl,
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
            .remove("imported_sync_format")
    } else {
        ed.putString("imported_sync_name", summary.strategyName)
            .putString("imported_sync_code", summary.shareCode ?: "")
            .putString("imported_sync_needs_tunnel", JSONArray(summary.needsTunnel).toString())
            .putInt("imported_sync_split_len", summary.splitChunkLen ?: 0)
            .putInt("imported_sync_fake_ttl", summary.fakeTtl ?: 0)
            .putString("imported_sync_format", summary.formatLabel)
    }
    ed.apply()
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
            UiCompatMode.MODE_C.wireId -> UiCompatMode.MODE_C
            else -> UiCompatMode.MODE_A
        }
        if (raw == UiCompatMode.MODE_B.wireId) {
            prefs.edit().putString("selected_mode", UiCompatMode.MODE_A.wireId).apply()
        }
        mutableStateOf(restored)
    }
    var tgProxyEnabled by remember { mutableStateOf(prefs.getBoolean("tg_proxy_enabled", true)) }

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

    var syncInput by remember { mutableStateOf("") }
    var importedSync by remember { mutableStateOf(loadStoredSync(prefs)) }
    var happExportPreview by remember { mutableStateOf("") }
    var showExclusions by remember { mutableStateOf(false) }

    var stats by remember { mutableStateOf(MobileStats()) }
    var coreVersion by remember { mutableStateOf("1.0.0") }
    var statusMessage by remember { mutableStateOf("Инициализация ядра...") }

    val disallowedPackages = remember {
        ZeroDpiVpnService.DEFAULT_DISALLOWED_ANDROID_PACKAGES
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
        if (!granted) {
            notify("Уведомление сервиса отключено: Android может остановить прокси в фоне")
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
                    tgProxyEnabled = tgEnabledFromBundle,
                    formatLabel = fmtLabel,
                )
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
        val (ver, initialCands, initialStats) = withContext(Dispatchers.IO) {
            Triple(
                NativeBridge.version(),
                NativeBridge.probeCandidates(ProbeDepth.FAST.wireId),
                NativeBridge.stats(),
            )
        }
        coreVersion = ver
        candidates = initialCands
        val savedCandId = prefs.getString("selected_candidate_id", null)
        selectedCandidate = initialCands.firstOrNull { it.id == savedCandId } ?: initialCands.firstOrNull()
        stats = initialStats
        statusMessage = if (initialStats.running) {
            "Ядро v$ver активно"
        } else {
            "Ядро v$ver готово"
        }
        while (true) {
            delay(1000L)
            stats = withContext(Dispatchers.IO) { NativeBridge.stats() }
        }
    }

    fun buildCurrentConfigJson(): String = NativeBridge.buildConfigJson(
        mode = selectedMode.wireId,
        tgProxyEnabled = tgProxyEnabled,
        strategyShareCode = importedSync?.shareCode,
        splitChunkLen = importedSync?.splitChunkLen ?: selectedCandidate?.splitChunkLen ?: 2,
        fakeTtl = importedSync?.fakeTtl ?: selectedCandidate?.fakeTtl,
        desyncKind = if (importedSync != null) null else selectedCandidate?.desyncKind,
        needsTunnel = importedSync?.needsTunnel.orEmpty(),
        personalVpnUri = savedVpnUri.ifBlank { null },
        disallowedPackages = disallowedPackages,
    )

    fun startBypass(onComplete: ((Boolean) -> Unit)? = null) {
        if (selectedMode == UiCompatMode.MODE_B) {
            selectedMode = UiCompatMode.MODE_A
            prefs.edit().putString("selected_mode", UiCompatMode.MODE_A.wireId).apply()
        }
        ensureNotificationPermission()
        val cfg = buildCurrentConfigJson()
        scope.launch {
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
        statusMessage = "Идёт проверка стратегий (${probeDepth.label})..."
        scope.launch {
            val report = withContext(Dispatchers.IO) {
                NativeBridge.autoProbe(probeDepth.wireId)
            }
            lastProbeReport = report
            candidates = report.candidates
            telegramDcs = report.telegramDcs
            val best = report.bestCandidateId?.let { id -> report.candidates.firstOrNull { it.id == id } }
            if (best != null) {
                selectedCandidate = best
                prefs.edit().putString("selected_candidate_id", best.id).apply()
                importedSync = null
                saveStoredSync(prefs, null)
                notify("Подобран #1: ${best.name} (${best.passed}/${best.total})")
            } else {
                notify(report.error ?: "Подбор завершён: домены недоступны")
            }
            probing = false
        }
    }

    Scaffold(
        containerColor = ZeroDpiColors.Bg,
        snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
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
                StatusChip(
                    text = when (currentTab) {
                        MainTab.DECK -> if (stats.running) "v$coreVersion · LIVE" else "v$coreVersion"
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
                    activeStrategyLabel = importedSync?.strategyName
                        ?: selectedCandidate?.name
                        ?: "TLS Record Split (SNI-Mid)",
                    tgProxyEnabled = tgProxyEnabled,
                    statusMessage = statusMessage,
                    onToggleStartStop = { if (stats.running) stopBypass() else startBypass() },
                    onToggleTgProxy = { enabled ->
                        tgProxyEnabled = enabled
                        prefs.edit().putBoolean("tg_proxy_enabled", enabled).apply()
                        if (stats.running) {
                            startBypass()
                        } else {
                            notify(if (enabled) "TG WS-Proxy включён" else "TG WS-Proxy выключен")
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
                )

                MainTab.PROBE -> ProbeTabContent(
                    probeDepth = probeDepth,
                    probing = probing,
                    candidates = candidates,
                    selectedCandidateId = selectedCandidate?.id,
                    lastReport = lastProbeReport,
                    telegramDcs = telegramDcs,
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
                        selectedCandidate = cand
                        prefs.edit().putString("selected_candidate_id", cand.id).apply()
                        importedSync = null
                        saveStoredSync(prefs, null)
                        notify("Выбрана стратегия: ${cand.name}")
                        if (stats.running) {
                            startBypass()
                        }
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
                    exclusions = disallowedPackages,
                    showExclusions = showExclusions,
                    happExportPreview = happExportPreview,
                    onSelectMode = { mode ->
                        if (mode == UiCompatMode.MODE_B) {
                            notify("Mode B (TUN) временно недоступен — используйте Mode A или Mode C")
                        } else {
                            selectedMode = mode
                            prefs.edit().putString("selected_mode", mode.wireId).apply()
                            notify("Режим: ${mode.title}")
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
                                            fetchSubscriptionHttpsSsrfSafe(trimmed)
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
                                        fetchSubscriptionHttpsSsrfSafe(sub)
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
                        selectedSubNodeName = ""
                        vpnUriInput = ""
                        VpnSecretStore.clear(prefs)
                        notify("Личный VPN-ключ удалён")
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
                    onToggleExclusions = { showExclusions = !showExclusions },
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
}

@Composable
private fun DeckTabContent(
    stats: MobileStats,
    selectedMode: UiCompatMode,
    activeStrategyLabel: String,
    tgProxyEnabled: Boolean,
    statusMessage: String,
    onToggleStartStop: () -> Unit,
    onToggleTgProxy: (Boolean) -> Unit,
    onOpenTelegram: () -> Unit,
    onCopyMtproto: () -> Unit,
    onGoToProbe: () -> Unit,
) {
    ZeroDpiBlock(hero = true) {
        SectionHeader(
            title = "01 // СТАТУС",
            rightText = "${selectedMode.shortLabel} · ${if (stats.running) "LIVE" else "IDLE"}",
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
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            MetricTile(
                "TG WS",
                maxOf(stats.tgWsConnections, stats.mtprotoTunneled).toString(),
                ZeroDpiColors.Accent,
                Modifier.weight(1f),
            )
            MetricTile("SPLIT", stats.splitHellosSent.toString(), ZeroDpiColors.OkText, Modifier.weight(1f))
            MetricTile("ТРАФИК", formatBytes(stats.bytesTx + stats.bytesRx), ZeroDpiColors.Text, Modifier.weight(1f))
        }
        Spacer(modifier = Modifier.height(10.dp))
        TacticalButton(
            text = if (stats.running) "Остановить обход" else "Запустить обход",
            onClick = onToggleStartStop,
            tone = if (stats.running) ButtonTone.STOP else ButtonTone.CTA,
            modifier = Modifier.fillMaxWidth(),
        )
    }

    if (selectedMode == UiCompatMode.MODE_A) {
        ZeroDpiBlock(borderColor = Color(0x6622D3EE)) {
            SectionHeader(title = "01A // КАК ПОДКЛЮЧИТЬ MODE A", rightText = "SOCKS5 127.0.0.1:10808")
            Text(
                text = "Mode A запускает локальный SOCKS5 (127.0.0.1:10808) и MTProto для Telegram (127.0.0.1:1080) для приложений с поддержкой прокси. Для обхода во всех приложениях переключитесь на Mode C (Happ / sing-box) во вкладке «Маршруты».",
                fontSize = 11.5.sp,
                color = ZeroDpiColors.Muted,
            )
        }
    }

    ZeroDpiBlock {
        SectionHeader(
            title = "02 // TELEGRAM WS",
            rightText = if (tgProxyEnabled) "MTPROTO 127.0.0.1:1080" else "ВЫКЛ",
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
                    "MTProto + SOCKS5 → wss://kws*.web.telegram.org",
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
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "Ошибка прокси: ${stats.lastError}",
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(2.dp))
                    .background(ZeroDpiColors.BadDim)
                    .border(1.dp, Color(0x85EF4444), RoundedCornerShape(2.dp))
                    .padding(horizontal = 8.dp, vertical = 6.dp),
                fontFamily = FontFamily.Monospace,
                fontSize = 10.5.sp,
                color = ZeroDpiColors.BadText,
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
}

@Composable
private fun ProbeTabContent(
    probeDepth: ProbeDepth,
    probing: Boolean,
    candidates: List<MobileProbeCandidate>,
    selectedCandidateId: String?,
    lastReport: MobileProbeReport?,
    telegramDcs: List<TelegramDcStatus>,
    onChangeDepth: (ProbeDepth) -> Unit,
    onRunProbe: () -> Unit,
    onSelectCandidate: (MobileProbeCandidate) -> Unit,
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
            if (lastReport.bestDomainResults.isNotEmpty()) {
                Spacer(modifier = Modifier.height(8.dp))
                Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                    lastReport.bestDomainResults.forEach { dom ->
                        TrafficLaneRow(
                            title = dom.host,
                            tag = if (dom.passed) "OK · ${dom.latencyMs ?: 0}ms" else "FAIL",
                            tone = if (dom.passed) ChipTone.OK else ChipTone.BAD,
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
        Spacer(modifier = Modifier.height(10.dp))
        TacticalButton(
            text = "Открыть топ-профили zerodpi.space",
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
    exclusions: List<String>,
    showExclusions: Boolean,
    happExportPreview: String,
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
        enabledOf = { it != UiCompatMode.MODE_B },
    )
    Text(
        text = "Mode B (VPN TUN) временно отключён — используйте Mode A или Mode C (Happ).",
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
                    UiCompatMode.MODE_B -> "VPN + SPLIT"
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
                    UiCompatMode.MODE_B -> if (hasVpnKey) "VPN + ROUTE" else "НУЖЕН КЛЮЧ"
                    UiCompatMode.MODE_A -> if (hasVpnKey) "КЛЮЧ ГОТОВ" else "ТОЛЬКО КЛЮЧ"
                },
                when {
                    hasVpnKey -> ChipTone.OK
                    selectedMode == UiCompatMode.MODE_C -> ChipTone.WARN
                    selectedMode == UiCompatMode.MODE_B -> ChipTone.BAD
                    else -> ChipTone.NEUTRAL
                },
            )
        }
    }

    ZeroDpiBlock(
        borderColor = if (hasVpnKey) Color(0x7322C55E) else ZeroDpiColors.Grid,
    ) {
        SectionHeader(
            title = "02 // ЛИЧНЫЙ VPN-КЛЮЧ",
            rightText = when {
                subLoading -> "ЗАГРУЗКА…"
                hasVpnKey -> "ГОТОВ"
                else -> "NEEDS_TUNNEL"
            },
            rightColor = if (hasVpnKey) ZeroDpiColors.OkText else ZeroDpiColors.Muted,
        )
        if (hasVpnKey) {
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
        }
        if (subNodes.isNotEmpty()) {
            Text(
                text = "Узлы подписки (${subNodes.size}):",
                fontFamily = FontFamily.Monospace,
                fontSize = 10.sp,
                color = ZeroDpiColors.Muted,
            )
            Spacer(modifier = Modifier.height(5.dp))
            Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                subNodes.forEach { node ->
                    val isSelected = node.name.equals(selectedSubNodeName, ignoreCase = true)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(2.dp))
                            .background(if (isSelected) Color(0x1F22D3EE) else ZeroDpiColors.Inset)
                            .border(
                                1.dp,
                                if (isSelected) ZeroDpiColors.Accent else ZeroDpiColors.Grid,
                                RoundedCornerShape(2.dp),
                            )
                            .clickable { onSelectSubNode(node) }
                            .padding(horizontal = 9.dp, vertical = 7.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = node.name,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
                            color = if (isSelected) ZeroDpiColors.Accent else ZeroDpiColors.Text,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f),
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = node.protocol.uppercase(),
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.sp,
                            color = if (isSelected) ZeroDpiColors.OkText else ZeroDpiColors.Muted,
                        )
                    }
                }
            }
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
        Spacer(modifier = Modifier.height(9.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            TacticalButton(
                text = if (subLoading) "Загрузка…" else "Сохранить",
                onClick = onSaveVpnUri,
                tone = ButtonTone.CTA,
                enabled = !subLoading,
                modifier = Modifier.weight(1f),
            )
            TacticalButton(
                text = "Очистить",
                onClick = onClearVpnUri,
                enabled = !subLoading,
                modifier = Modifier.weight(1f),
            )
        }
        if (hasSubscription) {
            Spacer(modifier = Modifier.height(7.dp))
            TacticalButton(
                text = if (subLoading) "Обновление подписки…" else "Обновить подписку",
                onClick = onRefreshVpnSub,
                tone = ButtonTone.ACCENT,
                enabled = !subLoading,
                modifier = Modifier.fillMaxWidth(),
            )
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
                text = "Исключения (${exclusions.size})",
                onClick = onToggleExclusions,
                modifier = Modifier.weight(1f),
            )
        }
        if (showExclusions) {
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                exclusions.joinToString("\n"),
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(2.dp))
                    .background(ZeroDpiColors.Inset)
                    .border(1.dp, ZeroDpiColors.Grid, RoundedCornerShape(2.dp))
                    .padding(8.dp),
                fontFamily = FontFamily.Monospace,
                fontSize = 10.5.sp,
                color = ZeroDpiColors.Muted,
            )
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
            .padding(horizontal = 9.dp, vertical = 7.dp),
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
            fontSize = 12.sp,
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
