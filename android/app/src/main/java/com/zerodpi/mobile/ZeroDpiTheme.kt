package com.zerodpi.mobile

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

object ZeroDpiColors {
    val Bg = Color(0xFF0B0F17)
    val Panel = Color(0xFF131A26)
    val PanelHeroStart = Color(0xFF152134)
    val Panel2 = Color(0xFF1A2334)
    val Inset = Color(0xFF0E1420)
    val Grid = Color(0xFF253147)
    val GridHi = Color(0xFF344563)
    val Text = Color(0xFFE6EDF7)
    val Muted = Color(0xFF8EA0B8)
    val Accent = Color(0xFF22D3EE)
    val AccentDim = Color(0x1F22D3EE)
    val Cta = Color(0xFF3B82F6)
    val CtaDim = Color(0x293B82F6)
    val Ok = Color(0xFF22C55E)
    val OkText = Color(0xFF4ADE80)
    val OkDim = Color(0x2422C55E)
    val Warn = Color(0xFFF59E0B)
    val WarnText = Color(0xFFFBBF24)
    val WarnDim = Color(0x24F59E0B)
    val Bad = Color(0xFFEF4444)
    val BadText = Color(0xFFFCA5A5)
    val BadDim = Color(0x24EF4444)
}

val ZeroDpiColorScheme = darkColorScheme(
    primary = ZeroDpiColors.Cta,
    onPrimary = Color.White,
    secondary = ZeroDpiColors.Accent,
    onSecondary = Color(0xFF06141B),
    background = ZeroDpiColors.Bg,
    onBackground = ZeroDpiColors.Text,
    surface = ZeroDpiColors.Panel,
    onSurface = ZeroDpiColors.Text,
    surfaceVariant = ZeroDpiColors.Inset,
    onSurfaceVariant = ZeroDpiColors.Muted,
    outline = ZeroDpiColors.Grid,
    error = ZeroDpiColors.Bad,
    onError = Color.White,
)

enum class ChipTone { NEUTRAL, ACCENT, CTA, OK, WARN, BAD }

enum class ButtonTone { NEUTRAL, CTA, ACCENT, STOP }

@Composable
fun ZeroDpiLogoBadge(size: Dp = 28.dp) {
    Box(
        modifier = Modifier
            .size(size)
            .clip(RoundedCornerShape(5.dp))
            .background(ZeroDpiColors.Inset)
            .border(1.dp, ZeroDpiColors.GridHi, RoundedCornerShape(5.dp)),
        contentAlignment = Alignment.Center,
    ) {
        Image(
            painter = painterResource(id = R.drawable.ic_launcher_foreground),
            contentDescription = "ZeroDPI",
            modifier = Modifier.fillMaxSize(),
        )
    }
}

@Composable
fun ZeroDpiBlock(
    modifier: Modifier = Modifier,
    hero: Boolean = false,
    borderColor: Color = if (hero) Color(0x5C22D3EE) else ZeroDpiColors.Grid,
    content: @Composable ColumnScope.() -> Unit,
) {
    val bgBrush = if (hero) {
        Brush.linearGradient(listOf(ZeroDpiColors.PanelHeroStart, ZeroDpiColors.Panel))
    } else {
        Brush.linearGradient(listOf(ZeroDpiColors.Panel, ZeroDpiColors.Panel))
    }
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(3.dp))
            .background(bgBrush)
            .border(1.dp, borderColor, RoundedCornerShape(3.dp))
            .padding(12.dp),
        content = content,
    )
}

@Composable
fun SectionHeader(
    title: String,
    rightText: String,
    rightColor: Color = ZeroDpiColors.Muted,
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = title.uppercase(),
                fontFamily = FontFamily.Monospace,
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 0.8.sp,
                color = ZeroDpiColors.Accent,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = rightText.uppercase(),
                fontFamily = FontFamily.Monospace,
                fontSize = 10.sp,
                fontWeight = FontWeight.Medium,
                letterSpacing = 0.6.sp,
                color = rightColor,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Spacer(modifier = Modifier.height(6.dp))
        HorizontalDivider(thickness = 1.dp, color = ZeroDpiColors.Grid)
        Spacer(modifier = Modifier.height(10.dp))
    }
}

@Composable
fun StatusChip(
    text: String,
    tone: ChipTone = ChipTone.NEUTRAL,
    modifier: Modifier = Modifier,
) {
    val (bg, border, fg) = when (tone) {
        ChipTone.NEUTRAL -> Triple(ZeroDpiColors.Panel2, ZeroDpiColors.GridHi, ZeroDpiColors.Muted)
        ChipTone.ACCENT -> Triple(ZeroDpiColors.AccentDim, Color(0x7322D3EE), ZeroDpiColors.Accent)
        ChipTone.CTA -> Triple(ZeroDpiColors.CtaDim, Color(0x733B82F6), Color(0xFF93C5FD))
        ChipTone.OK -> Triple(ZeroDpiColors.OkDim, Color(0x7322C55E), ZeroDpiColors.OkText)
        ChipTone.WARN -> Triple(ZeroDpiColors.WarnDim, Color(0x73F59E0B), ZeroDpiColors.WarnText)
        ChipTone.BAD -> Triple(ZeroDpiColors.BadDim, Color(0x73EF4444), ZeroDpiColors.BadText)
    }
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(3.dp),
        color = bg,
        border = BorderStroke(1.dp, border),
    ) {
        Text(
            text = text,
            modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp),
            fontFamily = FontFamily.Monospace,
            fontSize = 10.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = 0.4.sp,
            color = fg,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
fun TacticalButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    tone: ButtonTone = ButtonTone.NEUTRAL,
    enabled: Boolean = true,
) {
    val (bg, border, fg) = when (tone) {
        ButtonTone.NEUTRAL -> Triple(ZeroDpiColors.Panel2, ZeroDpiColors.GridHi, ZeroDpiColors.Text)
        ButtonTone.CTA -> Triple(ZeroDpiColors.Cta, ZeroDpiColors.Cta, Color.White)
        ButtonTone.ACCENT -> Triple(ZeroDpiColors.AccentDim, Color(0x7322D3EE), ZeroDpiColors.Accent)
        ButtonTone.STOP -> Triple(ZeroDpiColors.BadDim, Color(0x85EF4444), ZeroDpiColors.BadText)
    }
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.height(38.dp),
        shape = RoundedCornerShape(3.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = bg,
            contentColor = fg,
            disabledContainerColor = ZeroDpiColors.Inset,
            disabledContentColor = ZeroDpiColors.Muted,
        ),
        border = BorderStroke(1.dp, if (enabled) border else ZeroDpiColors.Grid),
        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
        elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp, 0.dp),
    ) {
        Text(
            text = text.uppercase(),
            fontFamily = FontFamily.Monospace,
            fontSize = 11.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = 0.5.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
fun <T> SegmentedControl(
    items: List<T>,
    selected: T,
    labelOf: (T) -> String,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
    enabledOf: (T) -> Boolean = { true },
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(3.dp))
            .background(ZeroDpiColors.Inset)
            .border(1.dp, ZeroDpiColors.Grid, RoundedCornerShape(3.dp))
            .padding(3.dp),
        horizontalArrangement = Arrangement.spacedBy(3.dp),
    ) {
        items.forEach { item ->
            val enabled = enabledOf(item)
            val active = item == selected
            Box(
                modifier = Modifier
                    .weight(1f)
                    .height(30.dp)
                    .clip(RoundedCornerShape(2.dp))
                    .background(if (active) ZeroDpiColors.Cta else Color.Transparent)
                    .clickable(enabled = enabled) { onSelect(item) },
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = labelOf(item),
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = when {
                        active -> Color.White
                        !enabled -> ZeroDpiColors.Muted.copy(alpha = 0.45f)
                        else -> ZeroDpiColors.Muted
                    },
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

@Composable
fun NavVectorIcon(kind: Int, tint: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.size(16.dp)) {
        val w = size.width
        val h = size.height
        val stroke = Stroke(width = 1.7.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
        when (kind) {
            0 -> {
                // Shield (Пульт)
                val p = Path().apply {
                    moveTo(w * 0.50f, h * 0.08f)
                    lineTo(w * 0.16f, h * 0.22f)
                    lineTo(w * 0.16f, h * 0.50f)
                    cubicTo(w * 0.16f, h * 0.72f, w * 0.30f, h * 0.87f, w * 0.50f, h * 0.94f)
                    cubicTo(w * 0.70f, h * 0.87f, w * 0.84f, h * 0.72f, w * 0.84f, h * 0.50f)
                    lineTo(w * 0.84f, h * 0.22f)
                    close()
                }
                drawPath(p, color = tint, style = stroke)
            }
            1 -> {
                // Search / Probe (Подбор)
                drawCircle(
                    color = tint,
                    radius = w * 0.29f,
                    center = Offset(w * 0.44f, h * 0.44f),
                    style = stroke,
                )
                drawLine(
                    color = tint,
                    start = Offset(w * 0.66f, h * 0.66f),
                    end = Offset(w * 0.88f, h * 0.88f),
                    strokeWidth = stroke.width,
                    cap = StrokeCap.Round,
                )
            }
            2 -> {
                // Route (Маршруты)
                val p = Path().apply {
                    moveTo(w * 0.16f, h * 0.26f)
                    lineTo(w * 0.72f, h * 0.26f)
                    cubicTo(w * 0.88f, h * 0.26f, w * 0.88f, h * 0.50f, w * 0.72f, h * 0.50f)
                    lineTo(w * 0.28f, h * 0.50f)
                    cubicTo(w * 0.12f, h * 0.50f, w * 0.12f, h * 0.74f, w * 0.28f, h * 0.74f)
                    lineTo(w * 0.84f, h * 0.74f)
                }
                drawPath(p, color = tint, style = stroke)
            }
            else -> {
                // QR Grid (Синхр.)
                val boxSize = Size(w * 0.30f, h * 0.30f)
                drawRect(tint, topLeft = Offset(w * 0.14f, h * 0.14f), size = boxSize, style = stroke)
                drawRect(tint, topLeft = Offset(w * 0.56f, h * 0.14f), size = boxSize, style = stroke)
                drawRect(tint, topLeft = Offset(w * 0.14f, h * 0.56f), size = boxSize, style = stroke)
                drawRect(tint, topLeft = Offset(w * 0.56f, h * 0.56f), size = boxSize, style = stroke)
            }
        }
    }
}
