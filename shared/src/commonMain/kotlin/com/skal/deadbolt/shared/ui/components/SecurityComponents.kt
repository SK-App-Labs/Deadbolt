package com.skal.deadbolt.shared.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicSecureTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.TextObfuscationMode
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.generator.SecretCharClass
import com.skal.deadbolt.core.generator.SecretCharClassifier
import com.skal.deadbolt.core.generator.strength.PasswordStrengthReport
import com.skal.deadbolt.core.generator.strength.StrengthTier
import com.skal.deadbolt.core.generator.strength.StrengthWarning
import com.skal.deadbolt.core.platform.biometrics.HardwareSecurityTier
import com.skal.deadbolt.core.platform.clipboard.ClipboardState
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
import com.skal.deadbolt.shared.ui.theme.DeadboltMotion
import com.skal.deadbolt.shared.ui.theme.DeadboltThemeTokens
import com.skal.deadbolt.shared.ui.theme.DeadboltTypography

/**
 * Renders a [SecretChars] in high-legibility monospace with semantic character-class color coding
 * (`LETTER`, `DIGIT`, `SYMBOL`, `SEPARATOR`) directly via `useChars`, or masked bullets when hidden.
 */
@Composable
fun ColorCodedSecretText(
    secret: SecretChars,
    revealed: Boolean,
    modifier: Modifier = Modifier,
    separator: Char? = null,
    style: TextStyle = DeadboltTypography.secretMonospace
) {
    val securityColors = DeadboltThemeTokens.securityColors
    if (!revealed || secret.isDestroyed) {
        Text(
            text = "••••••••••••••••",
            style = style,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = modifier
        )
        return
    }

    val annotated = secret.useChars { chars ->
        buildAnnotatedString {
            for (ch in chars) {
                val color = when (SecretCharClassifier.classify(ch, separator)) {
                    SecretCharClass.LETTER -> securityColors.letterColor
                    SecretCharClass.DIGIT -> securityColors.digitColor
                    SecretCharClass.SYMBOL -> securityColors.symbolColor
                    SecretCharClass.SEPARATOR -> securityColors.separatorColor
                }
                pushStyle(SpanStyle(color = color))
                append(ch)
                pop()
            }
        }
    }

    Text(
        text = annotated,
        style = style,
        modifier = modifier
    )
}

/**
 * Compact verified offline trust indicator with optional hardware security tier badge.
 */
@Composable
fun ZeroNetworkBadge(
    modifier: Modifier = Modifier,
    hardwareTier: HardwareSecurityTier? = null
) {
    val secColors = DeadboltThemeTokens.securityColors
    val tierSuffix = when (hardwareTier) {
        HardwareSecurityTier.STRONGBOX -> " \u2022 StrongBox"
        HardwareSecurityTier.TEE -> " \u2022 Hardware TEE"
        HardwareSecurityTier.SECURE_ENCLAVE -> " \u2022 Secure Enclave"
        else -> ""
    }
    Surface(
        color = secColors.verifiedContainer,
        contentColor = secColors.onVerifiedContainer,
        shape = RoundedCornerShape(8.dp),
        modifier = modifier
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
        ) {
            Icon(
                imageVector = DeadboltIcons.Shield,
                contentDescription = null,
                modifier = Modifier.size(16.dp)
            )
            Spacer(Modifier.width(6.dp))
            Text(
                text = "100% Offline \u2022 Zero Network Permission$tierSuffix",
                style = MaterialTheme.typography.labelMedium
            )
        }
    }
}

/**
 * Floating auto-wipe countdown banner observing [ClipboardState] with one-tap "Clear Now".
 */
@Composable
fun ClipboardCountdownBanner(
    clipboardState: ClipboardState,
    onClearNow: () -> Unit,
    modifier: Modifier = Modifier
) {
    AnimatedVisibility(
        visible = clipboardState is ClipboardState.Active,
        enter = fadeIn(DeadboltMotion.standardSpec()),
        exit = fadeOut(DeadboltMotion.standardSpec()),
        modifier = modifier
    ) {
        val active = clipboardState as? ClipboardState.Active ?: return@AnimatedVisibility
        val progress = if (active.totalSeconds > 0) {
            (active.remainingSeconds.toFloat() / active.totalSeconds.toFloat()).coerceIn(0f, 1f)
        } else {
            0f
        }

        Surface(
            color = MaterialTheme.colorScheme.inverseSurface,
            contentColor = MaterialTheme.colorScheme.inverseOnSurface,
            shape = RoundedCornerShape(12.dp),
            tonalElevation = 4.dp,
            shadowElevation = 4.dp,
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "Copied ${active.label} \u2022 Clearing in ${active.remainingSeconds}s",
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.weight(1f)
                    )
                    TextButton(onClick = onClearNow) {
                        Text(
                            text = "Clear Now",
                            color = MaterialTheme.colorScheme.inversePrimary
                        )
                    }
                }
                Spacer(Modifier.height(4.dp))
                LinearProgressIndicator(
                    progress = { progress },
                    modifier = Modifier.fillMaxWidth().height(3.dp),
                    color = MaterialTheme.colorScheme.inversePrimary,
                    trackColor = MaterialTheme.colorScheme.inverseOnSurface.copy(alpha = 0.2f)
                )
            }
        }
    }
}

/**
 * Hardened password input backed by Compose Foundation's mutable [TextFieldState] +
 * [BasicSecureTextField] (zero immutable [String] allocation per keystroke).
 */
@Composable
fun SecretPasswordField(
    state: TextFieldState,
    label: String,
    modifier: Modifier = Modifier,
    placeholder: String = "",
    supportingText: String? = null,
    isError: Boolean = false,
    enabled: Boolean = true,
    imeAction: ImeAction = ImeAction.Done,
    onKeyboardSubmit: (() -> Unit)? = null,
    wipeOnDispose: Boolean = true,
    trailingActions: (@Composable RowScope.() -> Unit)? = null
) {
    var revealed by remember { mutableStateOf(false) }

    if (wipeOnDispose) {
        DisposableEffect(state) {
            onDispose { state.wipeAndClear() }
        }
    }

    val borderColor = if (isError) {
        MaterialTheme.colorScheme.error
    } else {
        MaterialTheme.colorScheme.outline
    }

    Column(modifier = modifier.fillMaxWidth()) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelLarge,
            color = if (isError) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(Modifier.height(6.dp))
        Surface(
            shape = RoundedCornerShape(12.dp),
            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
            border = BorderStroke(1.dp, borderColor)
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 14.dp, end = 6.dp, top = 6.dp, bottom = 6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(modifier = Modifier.weight(1f)) {
                    if (state.text.isEmpty() && placeholder.isNotEmpty()) {
                        Text(
                            text = placeholder,
                            style = DeadboltTypography.secretMonospace,
                            color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.6f)
                        )
                    }
                    BasicSecureTextField(
                        state = state,
                        enabled = enabled,
                        textObfuscationMode = if (revealed) {
                            TextObfuscationMode.Visible
                        } else {
                            TextObfuscationMode.Hidden
                        },
                        textStyle = DeadboltTypography.secretMonospace.copy(
                            color = MaterialTheme.colorScheme.onSurface
                        ),
                        cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Password,
                            autoCorrectEnabled = false,
                            imeAction = imeAction
                        ),
                        onKeyboardAction = { onKeyboardSubmit?.invoke() },
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 8.dp)
                    )
                }
                trailingActions?.invoke(this)
                IconButton(onClick = { revealed = !revealed }, enabled = enabled) {
                    Icon(
                        imageVector = if (revealed) DeadboltIcons.VisibilityOff else DeadboltIcons.Visibility,
                        contentDescription = if (revealed) "Hide secret" else "Reveal secret",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
        if (!supportingText.isNullOrBlank()) {
            Spacer(Modifier.height(4.dp))
            Text(
                text = supportingText,
                style = MaterialTheme.typography.labelMedium,
                color = if (isError) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
fun PasswordStrengthMeter(
    report: PasswordStrengthReport?,
    modifier: Modifier = Modifier
) {
    if (report == null) return
    val secColors = DeadboltThemeTokens.securityColors
    val (progress, color, label) = when (report.tier) {
        StrengthTier.VERY_WEAK -> Triple(0.18f, MaterialTheme.colorScheme.error, "Very Weak")
        StrengthTier.WEAK -> Triple(0.36f, MaterialTheme.colorScheme.error, "Weak")
        StrengthTier.FAIR -> Triple(0.58f, secColors.onWarningContainer, "Fair")
        StrengthTier.STRONG -> Triple(0.82f, secColors.onVerifiedContainer, "Strong")
        StrengthTier.VERY_STRONG -> Triple(1.0f, secColors.onVerifiedContainer, "Very Strong")
    }

    Column(modifier = modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "Strength: $label",
                style = MaterialTheme.typography.labelMedium,
                color = color
            )
            Text(
                text = "${report.estimatedEntropyBits.toInt()} bits est.",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        Spacer(Modifier.height(6.dp))
        LinearProgressIndicator(
            progress = { progress },
            color = color,
            trackColor = MaterialTheme.colorScheme.surfaceVariant,
            modifier = Modifier
                .fillMaxWidth()
                .height(6.dp)
        )
        val topWarning = report.warnings.firstOrNull()
        if (topWarning != null) {
            Spacer(Modifier.height(4.dp))
            Text(
                text = warningMessage(topWarning),
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

private fun warningMessage(warning: StrengthWarning): String = when (warning) {
    StrengthWarning.EMPTY -> "Enter a master password."
    StrengthWarning.TOO_SHORT -> "Use at least 12 characters or a multi-word passphrase."
    StrengthWarning.LOW_UNIQUE_CHARACTERS -> "Add more distinct characters."
    StrengthWarning.REPEATED_SEQUENCE -> "Avoid repeated characters."
    StrengthWarning.ALPHABETICAL_OR_NUMERIC_SEQUENCE -> "Avoid sequential letters or numbers."
    StrengthWarning.KEYBOARD_WALK -> "Avoid predictable keyboard patterns."
    StrengthWarning.SINGLE_CHARACTER_CLASS -> "Mix uppercase, lowercase, digits, or symbols \u2014 or use Diceware words."
    StrengthWarning.COMMON_WEAK_PATTERN -> "Avoid common dictionary words or predictable patterns."
}
