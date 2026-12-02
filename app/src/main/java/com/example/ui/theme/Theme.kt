package com.example.ui.theme

import android.app.Activity
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.core.view.WindowCompat

private val AmoledDarkColorScheme = darkColorScheme(
    primary = CyberCyan,
    onPrimary = AmoledBlack,
    primaryContainer = CyberTealContainer,
    onPrimaryContainer = CyberCyan,
    secondary = StatusManual,
    onSecondary = AmoledBlack,
    secondaryContainer = Color(0xFF1F1938),
    onSecondaryContainer = StatusManual,
    tertiary = StatusPass,
    onTertiary = AmoledBlack,
    background = AmoledBlack,
    onBackground = TextPrimary,
    surface = CharcoalBase,
    onSurface = TextPrimary,
    surfaceVariant = CharcoalSurface,
    onSurfaceVariant = TextSecondary,
    surfaceContainerLowest = AmoledBlack,
    surfaceContainerLow = CharcoalBase,
    surfaceContainer = CharcoalSurface,
    surfaceContainerHigh = CharcoalElevated,
    surfaceContainerHighest = Color(0xFF1E2837),
    outline = CharcoalBorder,
    outlineVariant = Color(0xFF1A2330),
    error = SeverityCritical,
    onError = Color.White,
    errorContainer = Color(0xFF3B0D16),
    onErrorContainer = Color(0xFFFFB4BE)
)

private val CleanLightColorScheme = lightColorScheme(
    primary = LightPrimary,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFE0F2FE),
    onPrimaryContainer = Color(0xFF0C4A6E),
    secondary = Color(0xFF6D28D9),
    onSecondary = Color.White,
    background = LightBackground,
    onBackground = Color(0xFF0F172A),
    surface = LightSurface,
    onSurface = Color(0xFF0F172A),
    surfaceVariant = LightSurfaceVariant,
    onSurfaceVariant = Color(0xFF475569),
    outline = LightBorder,
    error = Color(0xFFDC2626),
    onError = Color.White
)

val AuditorShapes = Shapes(
    extraSmall = RoundedCornerShape(6.dp),
    small = RoundedCornerShape(8.dp),
    medium = RoundedCornerShape(12.dp),
    large = RoundedCornerShape(16.dp),
    extraLarge = RoundedCornerShape(20.dp)
)

@Composable
fun SecAuditorTheme(
    amoledDark: Boolean = true,
    content: @Composable () -> Unit
) {
    val colorScheme = if (amoledDark) AmoledDarkColorScheme else CleanLightColorScheme
    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            val window = (view.context as? Activity)?.window
            if (window != null) {
                WindowCompat.getInsetsController(window, view).isAppearanceLightStatusBars = !amoledDark
                WindowCompat.getInsetsController(window, view).isAppearanceLightNavigationBars = !amoledDark
            }
        }
    }

    MaterialTheme(
        colorScheme = colorScheme,
        typography = Typography,
        shapes = AuditorShapes,
        content = content
    )
}
