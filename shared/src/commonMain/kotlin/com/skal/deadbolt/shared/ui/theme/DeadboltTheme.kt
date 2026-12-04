package com.skal.deadbolt.shared.ui.theme

import androidx.compose.animation.core.Easing
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ButtonColors
import androidx.compose.material3.ButtonDefaults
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
    val warningAccent: Color,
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
    warningAccent = Color(0xFFD97706),
    warningContainer = Color(0xFFFEF3C7),
    onWarningContainer = Color(0xFF78350F),
    dangerContainer = Color(0xFFFEE2E2),
    onDangerContainer = Color(0xFF7F1D1D),
    verifiedContainer = Color(0xFFD1FAE5),
    onVerifiedContainer = Color(0xFF064E3B)
)

val DarkSecurityColors = DeadboltSecurityColors(
    letterColor = Color(0xFFE8EEF5),
    digitColor = Color(0xFF7CACF8),
    symbolColor = Color(0xFFF59E8B),
    separatorColor = Color(0xFF8A99AD),
    warningAccent = Color(0xFFF59E0B),
    warningContainer = Color(0xFF452A06),
    onWarningContainer = Color(0xFFFDE68A),
    dangerContainer = Color(0xFF4C1116),
    onDangerContainer = Color(0xFFFECACA),
    verifiedContainer = Color(0xFF063D2E),
    onVerifiedContainer = Color(0xFFA7F3D0)
)

val LocalDeadboltSecurityColors = staticCompositionLocalOf { LightSecurityColors }

private val DeadboltLightColorScheme = lightColorScheme(
    primary = Color(0xFF1B3A5F),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFD7E5F8),
    onPrimaryContainer = Color(0xFF0B1E36),
    secondary = Color(0xFF3E566E),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFDDE7F2),
    onSecondaryContainer = Color(0xFF132436),
    tertiary = Color(0xFF0F766E),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFCCFBF1),
    onTertiaryContainer = Color(0xFF063834),
    background = Color(0xFFF6F8FB),
    onBackground = Color(0xFF111827),
    surface = Color(0xFFF6F8FB),
    onSurface = Color(0xFF111827),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFFFFFFF),
    surfaceContainer = Color(0xFFF0F4F9),
    surfaceContainerHigh = Color(0xFFE7EDF5),
    surfaceContainerHighest = Color(0xFFDDE5F0),
    surfaceVariant = Color(0xFFE7EDF5),
    onSurfaceVariant = Color(0xFF475569),
    outline = Color(0xFF94A3B8),
    outlineVariant = Color(0xFFE2E8F0),
    error = Color(0xFFBA1A1A),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFFDAD6),
    onErrorContainer = Color(0xFF410002)
)

private val DeadboltDarkColorScheme = darkColorScheme(
    primary = Color(0xFF93C5FD),
    onPrimary = Color(0xFF0B1220),
    primaryContainer = Color(0xFF1A3554),
    onPrimaryContainer = Color(0xFFDCEBFF),
    secondary = Color(0xFFB5C7DC),
    onSecondary = Color(0xFF1E3144),
    secondaryContainer = Color(0xFF213042),
    onSecondaryContainer = Color(0xFFDCE7F5),
    tertiary = Color(0xFF5EEAD4),
    onTertiary = Color(0xFF043832),
    tertiaryContainer = Color(0xFF0E4F49),
    onTertiaryContainer = Color(0xFFCCFBF1),
    background = Color(0xFF0B0F14),
    onBackground = Color(0xFFE8EEF5),
    surface = Color(0xFF0B0F14),
    onSurface = Color(0xFFE8EEF5),
    surfaceContainerLowest = Color(0xFF070A0E),
    surfaceContainerLow = Color(0xFF131922),
    surfaceContainer = Color(0xFF171F2A),
    surfaceContainerHigh = Color(0xFF1E2836),
    surfaceContainerHighest = Color(0xFF263244),
    surfaceVariant = Color(0xFF1E2836),
    onSurfaceVariant = Color(0xFF9AA8BA),
    outline = Color(0xFF3A485C),
    outlineVariant = Color(0xFF232E3D),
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
fun deadboltPrimaryButtonColors(): ButtonColors = ButtonDefaults.buttonColors(
    containerColor = MaterialTheme.colorScheme.primary,
    contentColor = MaterialTheme.colorScheme.onPrimary,
    disabledContainerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
    disabledContentColor = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.55f)
)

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
