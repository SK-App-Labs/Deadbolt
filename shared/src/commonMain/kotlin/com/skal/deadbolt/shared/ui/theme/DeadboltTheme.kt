package com.skal.deadbolt.shared.ui.theme

import androidx.compose.animation.core.Easing
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

/**
 * Calm, predictable non-bouncy utility motion constants per ARCHITECTURE.md.
 */
object DeadboltMotion {
    const val STANDARD_DURATION_MS: Int = 220
    const val EMPHASIZED_DURATION_MS: Int = 300
    val StandardEasing: Easing = FastOutSlowInEasing

    fun <T> standardSpec() = tween<T>(durationMillis = STANDARD_DURATION_MS, easing = StandardEasing)
}

/**
 * Semantic security palette tokens for character-class monospace rendering and trust states.
 */
@Immutable
data class DeadboltSecurityColors(
    val letterColor: Color,
    val digitColor: Color,
    val symbolColor: Color,
    val separatorColor: Color,
    val warningContainer: Color,
    val onWarningContainer: Color,
    val dangerContainer: Color,
    val onDangerContainer: Color,
    val verifiedContainer: Color,
    val onVerifiedContainer: Color
)

val LightSecurityColors = DeadboltSecurityColors(
    letterColor = Color(0xFF141B29),
    digitColor = Color(0xFF0B57D0),
    symbolColor = Color(0xFFB3261E),
    separatorColor = Color(0xFF6B7280),
    warningContainer = Color(0xFFFEF3C7),
    onWarningContainer = Color(0xFF78350F),
    dangerContainer = Color(0xFFFEE2E2),
    onDangerContainer = Color(0xFF7F1D1D),
    verifiedContainer = Color(0xFFD1FAE5),
    onVerifiedContainer = Color(0xFF064E3B)
)

val DarkSecurityColors = DeadboltSecurityColors(
    letterColor = Color(0xFFE5EAF2),
    digitColor = Color(0xFF7CACF8),
    symbolColor = Color(0xFFF28B82),
    separatorColor = Color(0xFF9CA3AF),
    warningContainer = Color(0xFF452A06),
    onWarningContainer = Color(0xFFFDE68A),
    dangerContainer = Color(0xFF4C1116),
    onDangerContainer = Color(0xFFFECACA),
    verifiedContainer = Color(0xFF063D2E),
    onVerifiedContainer = Color(0xFFA7F3D0)
)

val LocalDeadboltSecurityColors = staticCompositionLocalOf { LightSecurityColors }

private val DeadboltLightColorScheme = lightColorScheme(
    primary = Color(0xFF1E3A5F),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFD6E4F7),
    onPrimaryContainer = Color(0xFF0D213B),
    secondary = Color(0xFF3E566E),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFDCE6F1),
    onSecondaryContainer = Color(0xFF162738),
    tertiary = Color(0xFF0F766E),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFCCFBF1),
    onTertiaryContainer = Color(0xFF063834),
    background = Color(0xFFF7F9FC),
    onBackground = Color(0xFF111827),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF111827),
    surfaceVariant = Color(0xFFE9EEF5),
    onSurfaceVariant = Color(0xFF475569),
    outline = Color(0xFFCBD5E1),
    error = Color(0xFFBA1A1A),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFFDAD6),
    onErrorContainer = Color(0xFF410002)
)

private val DeadboltDarkColorScheme = darkColorScheme(
    primary = Color(0xFFA8C7FA),
    onPrimary = Color(0xFF062E6F),
    primaryContainer = Color(0xFF1B3A63),
    onPrimaryContainer = Color(0xFFD6E4F7),
    secondary = Color(0xFFB5C7DC),
    onSecondary = Color(0xFF1E3144),
    secondaryContainer = Color(0xFF2B3F54),
    onSecondaryContainer = Color(0xFFDCE6F1),
    tertiary = Color(0xFF5EEAD4),
    onTertiary = Color(0xFF043832),
    tertiaryContainer = Color(0xFF0E4F49),
    onTertiaryContainer = Color(0xFFCCFBF1),
    background = Color(0xFF0C1118),
    onBackground = Color(0xFFE6ECF5),
    surface = Color(0xFF121924),
    onSurface = Color(0xFFE6ECF5),
    surfaceVariant = Color(0xFF1D2736),
    onSurfaceVariant = Color(0xFF9FB0C4),
    outline = Color(0xFF334155),
    error = Color(0xFFFFB4AB),
    onError = Color(0xFF690005),
    errorContainer = Color(0xFF93000A),
    onErrorContainer = Color(0xFFFFDAD6)
)

object DeadboltTypography {
    val secretMonospace = TextStyle(
        fontFamily = FontFamily.Monospace,
        fontWeight = FontWeight.Medium,
        fontSize = 15.sp,
        lineHeight = 22.sp,
        letterSpacing = 0.6.sp
    )

    val secretKeyMonospace = TextStyle(
        fontFamily = FontFamily.Monospace,
        fontWeight = FontWeight.SemiBold,
        fontSize = 14.sp,
        lineHeight = 22.sp,
        letterSpacing = 0.8.sp
    )

    val appTypography = Typography()
}

@Composable
fun DeadboltTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    val colorScheme = if (darkTheme) DeadboltDarkColorScheme else DeadboltLightColorScheme
    val securityColors = if (darkTheme) DarkSecurityColors else LightSecurityColors

    CompositionLocalProvider(LocalDeadboltSecurityColors provides securityColors) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = DeadboltTypography.appTypography,
            content = content
        )
    }
}

object DeadboltThemeTokens {
    val securityColors: DeadboltSecurityColors
        @Composable get() = LocalDeadboltSecurityColors.current
}
