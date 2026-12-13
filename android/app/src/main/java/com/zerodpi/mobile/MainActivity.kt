package com.zerodpi.mobile

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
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
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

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
        subtitle = "Локальный SOCKS5 + TLS-split + tg-ws на 127.0.0.1:10808",
    ),
    MODE_B(
        wireId = "mode_b_unified_vpn",
        shortLabel = "Mode B VPN",
        title = "Mode B · Единый VPN",
        subtitle = "Android VpnService с обходом банков, Госуслуг и игр",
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
    val needsTunnelCount: Int,
)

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

    var currentTab by remember { mutableStateOf(MainTab.DECK) }
    var selectedMode by remember { mutableStateOf(UiCompatMode.MODE_A) }
    var tgProxyEnabled by remember { mutableStateOf(true) }

    var probeDepth by remember { mutableStateOf(ProbeDepth.FAST) }
    var probing by remember { mutableStateOf(false) }
    var candidates by remember { mutableStateOf(NativeBridge.probeCandidates(ProbeDepth.FAST.wireId)) }
    var selectedCandidate by remember { mutableStateOf(candidates.firstOrNull()) }
    var telegramDcs by remember {
        mutableStateOf((1..5).map { TelegramDcStatus(it, "kws$it.web.telegram.org:443", false, null) })
    }

    var syncInput by remember { mutableStateOf("") }
    var importedSync by remember { mutableStateOf<ImportedSyncSummary?>(null) }
    var happExportPreview by remember { mutableStateOf("") }
    var showExclusions by remember { mutableStateOf(false) }

    var stats by remember { mutableStateOf(NativeBridge.stats()) }
    var statusMessage by remember { mutableStateOf("Ядро v${NativeBridge.version()} готово") }
    var pendingVpnConfig by remember { mutableStateOf<String?>(null) }

    val disallowedPackages = remember {
        NativeBridge.defaultDisallowedPackages().ifEmpty { ZeroDpiVpnService.DEFAULT_DISALLOWED_ANDROID_PACKAGES }
    }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        val cfg = pendingVpnConfig
        pendingVpnConfig = null
        if (result.resultCode == Activity.RESULT_OK && cfg != null) {
            startZeroDpiVpnService(context, cfg)
            statusMessage = "Mode B VPN запущен"
            stats = NativeBridge.stats()
        } else {
            statusMessage = "Доступ VPN отклонён пользователем"
        }
    }

    LaunchedEffect(Unit) {
        while (true) {
            stats = NativeBridge.stats()
            delay(1000L)
        }
    }

    fun buildCurrentConfigJson(): String = NativeBridge.buildConfigJson(
        mode = selectedMode.wireId,
        tgProxyEnabled = tgProxyEnabled,
        strategyShareCode = importedSync?.shareCode,
        splitChunkLen = selectedCandidate?.splitChunkLen ?: 2,
        fakeTtl = selectedCandidate?.fakeTtl,
        disallowedPackages = disallowedPackages,
    )

    fun startBypass() {
        val cfg = buildCurrentConfigJson()
        if (selectedMode == UiCompatMode.MODE_B) {
            val prepare = VpnService.prepare(context)
            if (prepare != null) {
                pendingVpnConfig = cfg
                vpnPermissionLauncher.launch(prepare)
            } else {
                startZeroDpiVpnService(context, cfg)
                statusMessage = "Mode B VPN запущен"
            }
        } else {
            val res = NativeBridge.start(cfg)
            statusMessage = if (res.optBoolean("ok", false)) {
                "Запущено (${selectedMode.shortLabel}) на ${res.optString("listen_addr")}"
            } else {
                "Ошибка запуска: ${res.optString("error")}"
            }
        }
        stats = NativeBridge.stats()
    }

    fun stopBypass() {
        if (selectedMode == UiCompatMode.MODE_B) {
            val stopIntent = Intent(context, ZeroDpiVpnService::class.java).apply {
                action = ZeroDpiVpnService.ACTION_STOP
            }
            context.startService(stopIntent)
        }
        NativeBridge.stop()
        stats = NativeBridge.stats()
        statusMessage = "Обход остановлен"
    }

    fun launchAutoProbe() {
        if (probing) return
        probing = true
        statusMessage = "Идёт проверка стратегий (${probeDepth.label})..."
        scope.launch {
            val report = withContext(Dispatchers.IO) {
                NativeBridge.autoProbe(probeDepth.wireId)
            }
            candidates = report.candidates
            telegramDcs = report.telegramDcs
            val best = report.bestCandidateId?.let { id -> report.candidates.firstOrNull { it.id == id } }
            if (best != null) {
                selectedCandidate = best
                statusMessage = "Подобран #1: ${best.name}"
            } else {
                statusMessage = report.error ?: "Подбор завершён"
            }
            probing = false
        }
    }

    Scaffold(
        containerColor = ZeroDpiColors.Bg,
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
                        MainTab.DECK -> if (stats.running) "v${NativeBridge.version()} · LIVE" else "v${NativeBridge.version()}"
                        MainTab.PROBE -> "БЕЗ ROOT"
                        MainTab.ROUTES -> "4 ПОЛОСЫ"
                        MainTab.SYNC -> "ZDPI-SYNC1"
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
                            .clickable { currentTab = tab },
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
                        ?: "TLS Split-2 + AutoTTL",
                    tgProxyEnabled = tgProxyEnabled,
                    statusMessage = statusMessage,
                    onToggleStartStop = { if (stats.running) stopBypass() else startBypass() },
                    onToggleTgProxy = { tgProxyEnabled = it },
                    onOpenTelegram = {
                        val tgUri = Uri.parse("tg://socks?server=127.0.0.1&port=1080")
                        runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, tgUri)) }
                            .onFailure { statusMessage = "Клиент Telegram не найден для tg://socks" }
                    },
                    onGoToProbe = { currentTab = MainTab.PROBE },
                )

                MainTab.PROBE -> ProbeTabContent(
                    probeDepth = probeDepth,
                    probing = probing,
                    candidates = candidates,
                    selectedCandidateId = selectedCandidate?.id,
                    telegramDcs = telegramDcs,
                    onChangeDepth = { depth ->
                        probeDepth = depth
                        if (!probing) {
                            candidates = NativeBridge.probeCandidates(depth.wireId)
                        }
                    },
                    onRunProbe = { launchAutoProbe() },
                    onSelectCandidate = { cand ->
                        selectedCandidate = cand
                        statusMessage = "Выбрана стратегия: ${cand.name}"
                        if (stats.running) {
                            startBypass()
                        }
                    },
                    onOpenHubTop = {
                        val uri = Uri.parse("https://zerodpi.space")
                        runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, uri)) }
                            .onFailure { statusMessage = "Не удалось открыть https://zerodpi.space" }
                    },
                )

                MainTab.ROUTES -> RoutesTabContent(
                    selectedMode = selectedMode,
                    exclusions = disallowedPackages,
                    showExclusions = showExclusions,
                    happExportPreview = happExportPreview,
                    onSelectMode = {
                        selectedMode = it
                        statusMessage = "Режим: ${it.title}"
                    },
                    onExportHapp = {
                        val exported = NativeBridge.exportHappChain(buildCurrentConfigJson())
                        if (exported.optBoolean("ok", false)) {
                            val jsonText = exported.optString("config_json")
                            happExportPreview = jsonText
                            copyToClipboard(context, "ZeroDPI Happ Chain", jsonText)
                            statusMessage = "JSON для Happ / sing-box скопирован"
                        } else {
                            statusMessage = "Ошибка экспорта: ${exported.optString("error")}"
                        }
                    },
                    onToggleExclusions = { showExclusions = !showExclusions },
                )

                MainTab.SYNC -> SyncTabContent(
                    syncInput = syncInput,
                    importedSync = importedSync,
                    onSyncInputChange = { syncInput = it },
                    onPasteClipboard = {
                        val clip = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                        val text = clip?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty()
                        if (text.isNotBlank()) {
                            syncInput = text.trim()
                            statusMessage = "Код синхронизации вставлен из буфера"
                        }
                    },
                    onImportBundle = {
                        val res = NativeBridge.importSyncBundle(syncInput)
                        if (res.optBoolean("ok", false)) {
                            val bundle = res.optJSONObject("bundle")
                            val code = bundle?.optString("strategy_share_code", "")
                                ?.takeIf { it.isNotBlank() && it != "null" }
                            val name = bundle?.optString("strategy_name", "")
                                ?.takeIf { it.isNotBlank() && it != "null" }
                                ?: "Synced Profile"
                            val targetsCount = bundle?.optJSONArray("targets")?.length() ?: 0
                            importedSync = ImportedSyncSummary(name, code, targetsCount)
                            statusMessage = "Профиль проверен и применён: $name"
                        } else {
                            statusMessage = "Ошибка импорта: ${res.optString("error")}"
                        }
                    },
                    onApplyAndSwitchToDeck = {
                        startBypass()
                        currentTab = MainTab.DECK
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
            MetricTile("TG WS", stats.tgWsConnections.toString(), ZeroDpiColors.Accent, Modifier.weight(1f))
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

    ZeroDpiBlock {
        SectionHeader(
            title = "02 // TELEGRAM WS",
            rightText = if (tgProxyEnabled) "127.0.0.1:1080" else "ВЫКЛ",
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
                    "SOCKS5 → wss://kws*.web.telegram.org",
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
        Spacer(modifier = Modifier.height(10.dp))
        TacticalButton(
            text = "Подключить Telegram в 1 тап",
            onClick = onOpenTelegram,
            tone = ButtonTone.ACCENT,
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

    ZeroDpiBlock {
        SectionHeader(title = "02 // КАНДИДАТЫ", rightText = "ТОП-${candidates.size}")
        Column(verticalArrangement = Arrangement.spacedBy(7.dp)) {
            candidates.take(5).forEachIndexed { idx, cand ->
                val active = cand.id == selectedCandidateId
                val pct = if (cand.total > 0) "${(cand.successRatio * 100).toInt()}% · ${cand.avgLatencyMs} мс" else "split=${cand.splitChunkLen} · ttl=${cand.fakeTtl ?: "def"}"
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
            title = "03 // TELEGRAM DC",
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
    exclusions: List<String>,
    showExclusions: Boolean,
    happExportPreview: String,
    onSelectMode: (UiCompatMode) -> Unit,
    onExportHapp: () -> Unit,
    onToggleExclusions: () -> Unit,
) {
    SegmentedControl(
        items = UiCompatMode.entries,
        selected = selectedMode,
        labelOf = { it.shortLabel },
        onSelect = onSelectMode,
    )

    ZeroDpiBlock {
        SectionHeader(title = "01 // КАРТА ТРАФИКА", rightText = "НА ТЕЛЕФОНЕ")
        Column(verticalArrangement = Arrangement.spacedBy(7.dp)) {
            TrafficLaneRow("Банки РФ, Госуслуги, игры", "DIRECT", ChipTone.OK)
            TrafficLaneRow("YouTube, Discord, web", "TLS SPLIT", ChipTone.ACCENT)
            TrafficLaneRow("Telegram чаты и медиа", "TG-WS", ChipTone.CTA)
            TrafficLaneRow("IpBlocked (needs_tunnel)", "HAPP VPN", ChipTone.WARN)
        }
    }

    ZeroDpiBlock {
        SectionHeader(title = "02 // HAPP / SING-BOX", rightText = "READY", rightColor = ZeroDpiColors.OkText)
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
        SectionHeader(title = "03 // БАНКОВСКИЙ ЩИТ", rightText = "LOCK", rightColor = ZeroDpiColors.OkText)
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
    onPasteClipboard: () -> Unit,
    onImportBundle: () -> Unit,
    onApplyAndSwitchToDeck: () -> Unit,
) {
    ZeroDpiBlock {
        SectionHeader(title = "01 // СИНХРОНИЗАЦИЯ С ПК", rightText = "ZDPI-SYNC1")
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(110.dp)
                .clip(RoundedCornerShape(3.dp))
                .background(ZeroDpiColors.Inset)
                .border(1.dp, ZeroDpiColors.Grid, RoundedCornerShape(3.dp)),
            contentAlignment = Alignment.Center,
        ) {
            Canvas(modifier = Modifier.fillMaxSize()) {
                val cx = size.width / 2f
                val cy = size.height / 2f
                val half = 30.dp.toPx()
                val arm = 12.dp.toPx()
                val sw = 2.dp.toPx()
                // Reticle corners
                drawLine(ZeroDpiColors.Accent, Offset(cx - half, cy - half), Offset(cx - half + arm, cy - half), sw)
                drawLine(ZeroDpiColors.Accent, Offset(cx - half, cy - half), Offset(cx - half, cy - half + arm), sw)
                drawLine(ZeroDpiColors.Accent, Offset(cx + half, cy - half), Offset(cx + half - arm, cy - half), sw)
                drawLine(ZeroDpiColors.Accent, Offset(cx + half, cy - half), Offset(cx + half, cy - half + arm), sw)
                drawLine(ZeroDpiColors.Accent, Offset(cx - half, cy + half), Offset(cx - half + arm, cy + half), sw)
                drawLine(ZeroDpiColors.Accent, Offset(cx - half, cy + half), Offset(cx - half, cy + half - arm), sw)
                drawLine(ZeroDpiColors.Accent, Offset(cx + half, cy + half), Offset(cx + half - arm, cy + half), sw)
                drawLine(ZeroDpiColors.Accent, Offset(cx + half, cy + half), Offset(cx + half, cy + half - arm), sw)
                // Scanline
                drawLine(ZeroDpiColors.Accent, Offset(cx - 22.dp.toPx(), cy), Offset(cx + 22.dp.toPx(), cy), sw)
            }
            Text(
                text = "Вставьте код zdpi-sync1 / zdpi1 с ZeroDPI Desktop",
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .padding(bottom = 8.dp),
                fontFamily = FontFamily.Monospace,
                fontSize = 10.sp,
                color = ZeroDpiColors.Muted,
                textAlign = TextAlign.Center,
            )
        }
        Spacer(modifier = Modifier.height(10.dp))
        OutlinedTextField(
            value = syncInput,
            onValueChange = onSyncInputChange,
            placeholder = {
                Text(
                    "zdpi-sync1:... / zdpi1:...",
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
            MetricTile("ФОРМАТ", "ZDPI-SYNC1", ZeroDpiColors.Accent, Modifier.weight(1f))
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

private fun startZeroDpiVpnService(context: Context, configJson: String) {
    val intent = Intent(context, ZeroDpiVpnService::class.java).apply {
        action = ZeroDpiVpnService.ACTION_START
        putExtra(ZeroDpiVpnService.EXTRA_CONFIG_JSON, configJson)
    }
    context.startForegroundService(intent)
}

private fun copyToClipboard(context: Context, label: String, text: String) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
    clipboard?.setPrimaryClip(ClipData.newPlainText(label, text))
}
