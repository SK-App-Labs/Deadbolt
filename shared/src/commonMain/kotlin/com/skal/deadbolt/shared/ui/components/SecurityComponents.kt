package com.skal.deadbolt.shared.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.generator.SecretCharClass
import com.skal.deadbolt.core.generator.SecretCharClassifier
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
 * Compact verified offline trust indicator.
 */
@Composable
fun ZeroNetworkBadge(modifier: Modifier = Modifier) {
    val secColors = DeadboltThemeTokens.securityColors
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
                text = "100% Offline • Zero Network Permission",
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
                        text = "Copied ${active.label} • Clearing in ${active.remainingSeconds}s",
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
 * Secure password input field disabling keyboard auto-correct/suggestions and clearing value on disposal.
 */
@Composable
fun SecretPasswordField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    isError: Boolean = false,
    supportingText: String? = null,
    imeAction: ImeAction = ImeAction.Done,
    onDone: (() -> Unit)? = null
) {
    var visible by remember { mutableStateOf(false) }

    DisposableEffect(Unit) {
        onDispose {
            onValueChange("")
        }
    }

    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label) },
        enabled = enabled,
        isError = isError,
        singleLine = true,
        textStyle = if (visible) DeadboltTypography.secretMonospace else MaterialTheme.typography.bodyLarge,
        visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(
            autoCorrectEnabled = false,
            keyboardType = KeyboardType.Password,
            imeAction = imeAction
        ),
        keyboardActions = KeyboardActions(
            onDone = { onDone?.invoke() }
        ),
        trailingIcon = {
            TextButton(onClick = { visible = !visible }, enabled = enabled) {
                Text(if (visible) "Hide" else "Show")
            }
        },
        supportingText = supportingText?.let { msg -> { Text(msg) } },
        modifier = modifier.fillMaxWidth()
    )
}
