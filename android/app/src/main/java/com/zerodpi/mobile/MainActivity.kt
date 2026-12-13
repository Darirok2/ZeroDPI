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
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay

private enum class UiCompatMode(
    val wireId: String,
    val title: String,
    val subtitle: String,
) {
    MODE_A(
        wireId = "mode_a_standalone_proxy",
        title = "Mode A: Рядом с Happ",
        subtitle = "Локальный SOCKS5/TLS-split + tg-ws-proxy на 127.0.0.1:1080 без перехвата VPN.",
    ),
    MODE_B(
        wireId = "mode_b_unified_vpn",
        title = "Mode B: Единый ZeroDPI VPN",
        subtitle = "Android VpnService с обходом банков, Госуслуг и игр.",
    ),
    MODE_C(
        wireId = "mode_c_happ_chain",
        title = "Mode C: Цепочка в Happ",
        subtitle = "Генерация sing-box / Happ JSON цепочки через 127.0.0.1:10808.",
    ),
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                ZeroDpiScreen()
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ZeroDpiScreen() {
    val context = LocalContext.current

    var selectedMode by remember { mutableStateOf(UiCompatMode.MODE_A) }
    var tgProxyEnabled by remember { mutableStateOf(true) }
    var syncInput by remember { mutableStateOf("") }
    var importedShareCode by remember { mutableStateOf<String?>(null) }
    var statusMessage by remember { mutableStateOf("Core v${NativeBridge.version()} ready") }
    var happExportPreview by remember { mutableStateOf("") }
    var stats by remember { mutableStateOf(NativeBridge.stats()) }
    var pendingVpnConfig by remember { mutableStateOf<String?>(null) }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        val cfg = pendingVpnConfig
        pendingVpnConfig = null
        if (result.resultCode == Activity.RESULT_OK && cfg != null) {
            startZeroDpiVpnService(context, cfg)
            statusMessage = "Mode B VPN service started"
            stats = NativeBridge.stats()
        } else {
            statusMessage = "VPN permission was declined"
        }
    }

    LaunchedEffect(stats.running) {
        while (true) {
            stats = NativeBridge.stats()
            delay(1000L)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("ZeroDPI Mobile") },
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(16.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text("Режим совместимости", style = MaterialTheme.typography.titleMedium)

                    UiCompatMode.entries.forEach { mode ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .selectable(
                                    selected = selectedMode == mode,
                                    onClick = { selectedMode = mode },
                                    role = Role.RadioButton,
                                )
                                .padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(
                                selected = selectedMode == mode,
                                onClick = null,
                            )
                            Column(modifier = Modifier.padding(start = 8.dp)) {
                                Text(mode.title, style = MaterialTheme.typography.bodyLarge)
                                Text(
                                    mode.subtitle,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Button(
                            onClick = {
                                val cfg = NativeBridge.buildConfigJson(
                                    mode = selectedMode.wireId,
                                    tgProxyEnabled = tgProxyEnabled,
                                    strategyShareCode = importedShareCode,
                                )
                                if (selectedMode == UiCompatMode.MODE_B) {
                                    val prepare = VpnService.prepare(context)
                                    if (prepare != null) {
                                        pendingVpnConfig = cfg
                                        vpnPermissionLauncher.launch(prepare)
                                    } else {
                                        startZeroDpiVpnService(context, cfg)
                                        statusMessage = "Mode B VPN started"
                                    }
                                } else {
                                    val res = NativeBridge.start(cfg)
                                    statusMessage = if (res.optBoolean("ok", false)) {
                                        "Started ${selectedMode.title} on ${res.optString("listen_addr")}"
                                    } else {
                                        "Start failed: ${res.optString("error")}"
                                    }
                                }
                                stats = NativeBridge.stats()
                            },
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("Запустить")
                        }

                        OutlinedButton(
                            onClick = {
                                if (selectedMode == UiCompatMode.MODE_B) {
                                    val stopIntent = Intent(context, ZeroDpiVpnService::class.java).apply {
                                        action = ZeroDpiVpnService.ACTION_STOP
                                    }
                                    context.startService(stopIntent)
                                }
                                NativeBridge.stop()
                                stats = NativeBridge.stats()
                                statusMessage = "Stopped"
                            },
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("Остановить")
                        }
                    }

                    if (selectedMode == UiCompatMode.MODE_C) {
                        OutlinedButton(
                            onClick = {
                                val cfg = NativeBridge.buildConfigJson(
                                    mode = selectedMode.wireId,
                                    tgProxyEnabled = tgProxyEnabled,
                                    strategyShareCode = importedShareCode,
                                )
                                val exported = NativeBridge.exportHappChain(cfg)
                                if (exported.optBoolean("ok", false)) {
                                    val jsonText = exported.optString("config_json")
                                    happExportPreview = jsonText
                                    copyToClipboard(context, "ZeroDPI Happ Chain", jsonText)
                                    statusMessage = "Happ / sing-box JSON copied to clipboard"
                                } else {
                                    statusMessage = "Export error: ${exported.optString("error")}"
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text("Экспорт Happ / sing-box JSON")
                        }
                    }

                    if (happExportPreview.isNotBlank()) {
                        Text(
                            text = happExportPreview,
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                }
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Встроенный tg-ws-proxy", style = MaterialTheme.typography.titleMedium)
                            Text(
                                "SOCKS5 -> wss://kws*.web.telegram.org (127.0.0.1:1080)",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Switch(
                            checked = tgProxyEnabled,
                            onCheckedChange = { tgProxyEnabled = it },
                        )
                    }

                    Button(
                        onClick = {
                            val tgUri = Uri.parse("tg://socks?server=127.0.0.1&port=1080")
                            val intent = Intent(Intent.ACTION_VIEW, tgUri)
                            try {
                                context.startActivity(intent)
                            } catch (_: Throwable) {
                                statusMessage = "Telegram client not found for tg://socks link"
                            }
                        },
                        enabled = tgProxyEnabled,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Подключить Telegram в 1 тап (tg://socks)")
                    }
                }
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text("Импорт стратегии и Sync Bundle", style = MaterialTheme.typography.titleMedium)
                    OutlinedTextField(
                        value = syncInput,
                        onValueChange = { syncInput = it },
                        label = { Text("zdpi-sync1:... / zdpi1:... / JSON") },
                        modifier = Modifier.fillMaxWidth(),
                        maxLines = 4,
                    )
                    Button(
                        onClick = {
                            val res = NativeBridge.importSyncBundle(syncInput)
                            if (res.optBoolean("ok", false)) {
                                val bundle = res.optJSONObject("bundle")
                                val shareCode = bundle?.optString("strategy_share_code", "")
                                if (!shareCode.isNullOrBlank()) {
                                    importedShareCode = shareCode
                                }
                                val name = bundle?.optString("strategy_name", "")?.ifBlank { "TG Proxy" }
                                statusMessage = "Imported bundle: $name"
                            } else {
                                statusMessage = "Import error: ${res.optString("error")}"
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Импортировать")
                    }
                }
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text("Живая статистика трафика", style = MaterialTheme.typography.titleMedium)
                    HorizontalDivider()
                    Text("Статус: ${if (stats.running) "Активен" else "Остановлен"} (${stats.mode})")
                    Text("Соединений всего: ${stats.connectionsTotal}")
                    Text("Telegram WS туннелей: ${stats.tgWsConnections}")
                    Text("Split ClientHello отправлено: ${stats.splitHellosSent}")
                    Text("Трафик TX / RX: ${stats.bytesTx} / ${stats.bytesRx} B")
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        statusMessage,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
            }
        }
    }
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
