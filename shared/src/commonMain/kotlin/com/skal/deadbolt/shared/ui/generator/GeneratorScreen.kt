package com.skal.deadbolt.shared.ui.generator

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.generator.GeneratedSecret
import com.skal.deadbolt.core.generator.GeneratorMode
import com.skal.deadbolt.core.generator.GeneratorPresets
import com.skal.deadbolt.core.generator.passphrase.PassphraseCasing
import com.skal.deadbolt.core.generator.passphrase.PassphraseSpec
import com.skal.deadbolt.core.generator.random.PasswordSpec
import com.skal.deadbolt.core.generator.strength.StrengthTier
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import com.skal.deadbolt.shared.session.GeneratorHistoryItemSummary
import com.skal.deadbolt.shared.ui.components.ColorCodedSecretText
import com.skal.deadbolt.shared.ui.components.DeadboltTextField
import com.skal.deadbolt.shared.ui.components.DisplayFormatting
import com.skal.deadbolt.shared.ui.components.ExpandableOptionRow
import com.skal.deadbolt.shared.ui.components.GeneratorPresetId
import com.skal.deadbolt.shared.ui.components.SecretMasking
import com.skal.deadbolt.shared.ui.components.SecureModalBottomSheet
import com.skal.deadbolt.shared.ui.components.TimestampFormatter
import com.skal.deadbolt.shared.ui.components.formatLocalBackupTimestamp
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
import com.skal.deadbolt.shared.ui.theme.DeadboltThemeTokens
import com.skal.deadbolt.shared.ui.theme.DeadboltTypography
import com.skal.deadbolt.shared.ui.theme.deadboltPrimaryButtonColors
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlin.math.roundToInt

@Composable
fun GeneratorScreen(
    container: DeadboltAppContainer,
    onCopyAndSaveAsNewEntry: (SecretChars) -> Unit,
    onShowMessage: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    GeneratorControlsBody(
        container = container,
        primaryActionLabel = "Copy & Save Entry",
        onPrimaryAction = { generated ->
            container.secureClipboard.copySecret(
                label = "Generated secret",
                secret = generated.secret
            )
            val handoffCopy = SecretChars.adopt(generated.secret.copyChars())
            val detached = detachGeneratedSecret(generated)
            val job = container.appScope.launch {
                try {
                    container.sessionManager.recordGeneratedSecret(detached)
                } finally {
                    detached.close()
                }
            }
            if (job.isCancelled) {
                detached.close()
            }
            onCopyAndSaveAsNewEntry(handoffCopy)
        },
        secondaryActionLabel = "Copy Only",
        onSecondaryAction = { generated ->
            container.secureClipboard.copySecret(
                label = "Generated secret",
                secret = generated.secret
            )
            val detached = detachGeneratedSecret(generated)
            val job = container.appScope.launch {
                try {
                    val res = container.sessionManager.recordGeneratedSecret(detached)
                    res.onSuccess {
                        onShowMessage("Copied (clears in 30s) & saved to encrypted history.")
                    }.onFailure { err ->
                        onShowMessage(
                            "Copied (clears in 30s), but history was not saved: " +
                                (err.message ?: "Vault locked.")
                        )
                    }
                } finally {
                    detached.close()
                }
            }
            if (job.isCancelled) {
                detached.close()
                onShowMessage("Copied to clipboard (clears in 30s).")
            }
        },
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp)
    )
}

private fun detachGeneratedSecret(generated: GeneratedSecret): GeneratedSecret = GeneratedSecret(
    secret = SecretChars.adopt(generated.secret.copyChars()),
    mode = generated.mode,
    entropyBits = generated.entropyBits,
    strengthTier = generated.strengthTier,
    createdAtEpochSeconds = generated.createdAtEpochSeconds
)

/**
 * Inline CSPRNG generator presented inside a hardened [SecureModalBottomSheet] (`FLAG_SECURE` enforced)
 * for direct insertion into `EntryEditorScreen`'s password field.
 */
@Composable
fun InlineGeneratorSheet(
    container: DeadboltAppContainer,
    onDismiss: () -> Unit,
    onUseSecret: (GeneratedSecret) -> Unit
) {
    SecureModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = 640.dp)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = "Generate Password",
                    style = MaterialTheme.typography.titleLarge
                )
                IconButton(onClick = onDismiss) {
                    Icon(DeadboltIcons.Close, contentDescription = "Close generator")
                }
            }

            GeneratorControlsBody(
                container = container,
                primaryActionLabel = "Use Password",
                onPrimaryAction = { generated ->
                    onUseSecret(detachGeneratedSecret(generated))
                },
                secondaryActionLabel = "Cancel",
                onSecondaryAction = { onDismiss() }
            )

            Spacer(Modifier.height(12.dp))
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
private fun GeneratorControlsBody(
    container: DeadboltAppContainer,
    primaryActionLabel: String,
    onPrimaryAction: (GeneratedSecret) -> Unit,
    secondaryActionLabel: String,
    onSecondaryAction: (GeneratedSecret) -> Unit,
    modifier: Modifier = Modifier
) {
    var mode by remember { mutableStateOf(GeneratorMode.RANDOM_PASSWORD) }

    // Random Password parameters
    var length by remember { mutableFloatStateOf(GeneratorPresets.STANDARD_LOGIN.length.toFloat()) }
    var includeUppercase by remember { mutableStateOf(true) }
    var includeLowercase by remember { mutableStateOf(true) }
    var includeDigits by remember { mutableStateOf(true) }
    var includeSymbols by remember { mutableStateOf(true) }
    var excludeAmbiguous by remember { mutableStateOf(false) }
    var customSymbolsInput by remember { mutableStateOf("") }
    var showAdvancedPasswordOptions by remember { mutableStateOf(false) }

    // Passphrase parameters
    var wordCount by remember { mutableIntStateOf(GeneratorPresets.MEMORABLE_PASSPHRASE.wordCount) }
    var separator by remember { mutableStateOf<Char?>('-') }
    var casing by remember { mutableStateOf(PassphraseCasing.LOWERCASE) }
    var includeNumber by remember { mutableStateOf(false) }

    fun buildSafePasswordSpec(): PasswordSpec {
        val sanitizedCustom = customSymbolsInput
            .filter { ch -> ch.code in 0x21..0x7E }
            .ifEmpty { null }
        val safeLength = length.roundToInt().coerceIn(8, 64)
        return runCatching {
            PasswordSpec(
                length = safeLength,
                includeUppercase = includeUppercase,
                includeLowercase = includeLowercase,
                includeDigits = includeDigits,
                includeSymbols = includeSymbols,
                customSymbols = sanitizedCustom,
                excludeAmbiguous = excludeAmbiguous,
                requireEachSelectedClass = true
            )
        }.getOrElse {
            PasswordSpec(
                length = safeLength,
                includeUppercase = includeUppercase,
                includeLowercase = includeLowercase,
                includeDigits = includeDigits,
                includeSymbols = includeSymbols,
                customSymbols = null,
                excludeAmbiguous = excludeAmbiguous,
                requireEachSelectedClass = true
            )
        }
    }

    fun buildPassphraseSpec(): PassphraseSpec = PassphraseSpec(
        wordCount = wordCount.coerceIn(PassphraseSpec.MIN_WORD_COUNT, PassphraseSpec.MAX_WORD_COUNT),
        separator = separator,
        casing = casing,
        includeNumber = includeNumber
    )

    var currentSecret by remember {
        mutableStateOf(container.secretGenerator.generatePassword(GeneratorPresets.STANDARD_LOGIN))
    }

    fun regenerate(targetMode: GeneratorMode = mode) {
        val next = when (targetMode) {
            GeneratorMode.RANDOM_PASSWORD -> container.secretGenerator.generatePassword(buildSafePasswordSpec())
            GeneratorMode.PASSPHRASE -> container.secretGenerator.generatePassphrase(buildPassphraseSpec())
        }
        currentSecret.close()
        currentSecret = next
        container.autoLockController.onUserInteraction()
    }

    // CRITICAL MEMORY HYGIENE: Zero active generated SecretChars on dispose.
    DisposableEffect(Unit) {
        onDispose {
            currentSecret.close()
        }
    }

    fun canDisableClass(currentlyEnabled: Boolean): Boolean {
        if (!currentlyEnabled) return true
        val activeCount = listOf(includeUppercase, includeLowercase, includeDigits, includeSymbols).count { it }
        return activeCount > 1
    }

    fun applyPreset(preset: GeneratorPresetId) {
        when (preset) {
            GeneratorPresetId.PASSWORD_STANDARD -> {
                mode = GeneratorMode.RANDOM_PASSWORD
                length = 20f
                includeUppercase = true
                includeLowercase = true
                includeDigits = true
                includeSymbols = true
                excludeAmbiguous = false
                customSymbolsInput = ""
                regenerate(GeneratorMode.RANDOM_PASSWORD)
            }
            GeneratorPresetId.PASSWORD_MAX -> {
                mode = GeneratorMode.RANDOM_PASSWORD
                length = 32f
                includeUppercase = true
                includeLowercase = true
                includeDigits = true
                includeSymbols = true
                excludeAmbiguous = false
                customSymbolsInput = ""
                regenerate(GeneratorMode.RANDOM_PASSWORD)
            }
            GeneratorPresetId.PASSPHRASE_MEMORABLE -> {
                mode = GeneratorMode.PASSPHRASE
                wordCount = 6
                separator = '-'
                casing = PassphraseCasing.LOWERCASE
                includeNumber = false
                regenerate(GeneratorMode.PASSPHRASE)
            }
            GeneratorPresetId.PASSPHRASE_MASTER -> {
                mode = GeneratorMode.PASSPHRASE
                wordCount = 7
                separator = '-'
                casing = PassphraseCasing.LOWERCASE
                includeNumber = false
                regenerate(GeneratorMode.PASSPHRASE)
            }
        }
    }

    Column(
        verticalArrangement = Arrangement.spacedBy(14.dp),
        modifier = modifier
    ) {
        // Hero Generated Secret Display Card
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier.padding(16.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    EntropyBadge(
                        entropyBits = currentSecret.entropyBits,
                        tier = currentSecret.strengthTier
                    )
                    IconButton(onClick = { regenerate() }) {
                        Icon(
                            imageVector = DeadboltIcons.Refresh,
                            contentDescription = "Regenerate secret"
                        )
                    }
                }

                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    ColorCodedSecretText(
                        secret = currentSecret.secret,
                        revealed = true,
                        separator = if (mode == GeneratorMode.PASSPHRASE) separator else null,
                        style = DeadboltTypography.secretMonospace,
                        modifier = Modifier.padding(16.dp)
                    )
                }

                Row(
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Button(
                        onClick = { onPrimaryAction(currentSecret) },
                        colors = deadboltPrimaryButtonColors(),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(primaryActionLabel, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    FilledTonalButton(
                        onClick = { onSecondaryAction(currentSecret) },
                        shape = RoundedCornerShape(12.dp)
                    ) {
                        Text(secondaryActionLabel, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                }
            }
        }

        // Mode Switcher
        val modes = listOf(
            GeneratorMode.RANDOM_PASSWORD to "Password",
            GeneratorMode.PASSPHRASE to "Passphrase"
        )
        SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
            modes.forEachIndexed { idx, (targetMode, label) ->
                SegmentedButton(
                    selected = mode == targetMode,
                    onClick = {
                        if (mode != targetMode) {
                            mode = targetMode
                            regenerate(targetMode)
                        }
                    },
                    shape = SegmentedButtonDefaults.itemShape(index = idx, count = modes.size),
                    icon = {},
                    label = {
                        Text(
                            text = label,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                )
            }
        }

        // Mode-Filtered 2-Button Quick Presets Row
        val presets = GeneratorPresetId.presetsFor(mode)
        Row(
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            presets.forEach { preset ->
                OutlinedButton(
                    onClick = { applyPreset(preset) },
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Text(
                        text = preset.label,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }

        // Mode-Specific Controls Card
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier.padding(16.dp)
            ) {
                if (mode == GeneratorMode.RANDOM_PASSWORD) {
                    Row(
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Length", style = MaterialTheme.typography.titleSmall)
                        Text(
                            text = DisplayFormatting.pluralize(length.roundToInt(), "character"),
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                    Slider(
                        value = length,
                        onValueChange = { nextVal ->
                            val prevInt = length.roundToInt()
                            val nextInt = nextVal.roundToInt()
                            length = nextVal
                            if (nextInt != prevInt) {
                                regenerate()
                            }
                        },
                        valueRange = 8f..64f
                    )

                    Text("Character Classes", style = MaterialTheme.typography.labelLarge)
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            FilterChip(
                                selected = includeUppercase,
                                onClick = {
                                    if (!includeUppercase || canDisableClass(includeUppercase)) {
                                        includeUppercase = !includeUppercase
                                        regenerate()
                                    }
                                },
                                label = {
                                    Text("Uppercase (A-Z)", maxLines = 1, overflow = TextOverflow.Ellipsis)
                                },
                                modifier = Modifier.weight(1f)
                            )
                            FilterChip(
                                selected = includeLowercase,
                                onClick = {
                                    if (!includeLowercase || canDisableClass(includeLowercase)) {
                                        includeLowercase = !includeLowercase
                                        regenerate()
                                    }
                                },
                                label = {
                                    Text("Lowercase (a-z)", maxLines = 1, overflow = TextOverflow.Ellipsis)
                                },
                                modifier = Modifier.weight(1f)
                            )
                        }
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            FilterChip(
                                selected = includeDigits,
                                onClick = {
                                    if (!includeDigits || canDisableClass(includeDigits)) {
                                        includeDigits = !includeDigits
                                        regenerate()
                                    }
                                },
                                label = {
                                    Text("Digits (0-9)", maxLines = 1, overflow = TextOverflow.Ellipsis)
                                },
                                modifier = Modifier.weight(1f)
                            )
                            FilterChip(
                                selected = includeSymbols,
                                onClick = {
                                    if (!includeSymbols || canDisableClass(includeSymbols)) {
                                        includeSymbols = !includeSymbols
                                        regenerate()
                                    }
                                },
                                label = {
                                    Text("Symbols (!@#)", maxLines = 1, overflow = TextOverflow.Ellipsis)
                                },
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }

                    ExpandableOptionRow(
                        title = "Advanced Options",
                        subtitle = if (!showAdvancedPasswordOptions) {
                            "Ambiguous characters & custom symbols"
                        } else {
                            null
                        },
                        expanded = showAdvancedPasswordOptions,
                        onToggle = { showAdvancedPasswordOptions = !showAdvancedPasswordOptions }
                    )

                    AnimatedVisibility(visible = showAdvancedPasswordOptions) {
                        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            GeneratorToggleRow(
                                label = "Exclude ambiguous (0, O, 1, l, I)",
                                checked = excludeAmbiguous,
                                onCheckedChange = {
                                    excludeAmbiguous = it
                                    regenerate()
                                }
                            )

                            if (includeSymbols) {
                                DeadboltTextField(
                                    value = customSymbolsInput,
                                    onValueChange = { next ->
                                        customSymbolsInput = next.filter { ch -> ch.code in 0x21..0x7E }
                                        regenerate()
                                    },
                                    label = "Custom Symbol Set (Optional)",
                                    placeholder = "Leave blank for default symbols",
                                    singleLine = true
                                )
                            }
                        }
                    }
                } else {
                    Row(
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Word Count", style = MaterialTheme.typography.titleSmall)
                        Text(
                            text = DisplayFormatting.formatWords(wordCount),
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                    Slider(
                        value = wordCount.toFloat(),
                        onValueChange = {
                            wordCount = it.roundToInt()
                            regenerate()
                        },
                        valueRange = 4f..12f,
                        steps = 7
                    )

                    Text("Separator", style = MaterialTheme.typography.labelLarge)
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        val separators: List<Pair<String, Char?>> = listOf(
                            "Hyphen (-)" to '-',
                            "Space" to ' ',
                            "Dot (.)" to '.',
                            "Underscore (_)" to '_',
                            "None" to null
                        )
                        separators.forEach { (label, sepChar) ->
                            FilterChip(
                                selected = separator == sepChar,
                                onClick = {
                                    separator = sepChar
                                    regenerate()
                                },
                                label = { Text(label, maxLines = 1) }
                            )
                        }
                    }

                    Text("Word Casing", style = MaterialTheme.typography.labelLarge)
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        val casings = listOf(
                            PassphraseCasing.LOWERCASE to "lowercase",
                            PassphraseCasing.TITLE_CASE to "Title Case",
                            PassphraseCasing.UPPERCASE to "UPPERCASE",
                            PassphraseCasing.RANDOM_WORD_UPPERCASE to "Random CAPS"
                        )
                        casings.forEach { (option, label) ->
                            FilterChip(
                                selected = casing == option,
                                onClick = {
                                    casing = option
                                    regenerate()
                                },
                                label = { Text(label, maxLines = 1) }
                            )
                        }
                    }

                    GeneratorToggleRow(
                        label = "Include a random number",
                        checked = includeNumber,
                        onCheckedChange = {
                            includeNumber = it
                            regenerate()
                        }
                    )
                }
            }
        }

        Spacer(Modifier.height(84.dp))
    }
}

@Composable
private fun EntropyBadge(
    entropyBits: Double,
    tier: StrengthTier
) {
    val secColors = DeadboltThemeTokens.securityColors
    val (bg, fg, label) = when (tier) {
        StrengthTier.VERY_WEAK -> Triple(secColors.dangerContainer, secColors.onDangerContainer, "Very Weak")
        StrengthTier.WEAK -> Triple(secColors.dangerContainer, secColors.onDangerContainer, "Weak")
        StrengthTier.FAIR -> Triple(secColors.warningContainer, secColors.onWarningContainer, "Fair")
        StrengthTier.STRONG -> Triple(secColors.verifiedContainer, secColors.onVerifiedContainer, "Strong")
        StrengthTier.VERY_STRONG -> Triple(secColors.verifiedContainer, secColors.onVerifiedContainer, "Very Strong")
    }
    Surface(
        color = bg,
        contentColor = fg,
        shape = RoundedCornerShape(999.dp)
    ) {
        Text(
            text = "$label \u2022 ${TimestampFormatter.formatOneDecimal(entropyBits)} bits",
            style = MaterialTheme.typography.labelMedium,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
        )
    }
}

@Composable
private fun GeneratorToggleRow(
    label: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
        modifier = Modifier.fillMaxWidth()
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.weight(1f)
        )
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange
        )
    }
}

@Composable
fun GeneratorHistoryBottomSheet(
    container: DeadboltAppContainer,
    historyItems: List<GeneratorHistoryItemSummary>,
    onDismiss: () -> Unit,
    onShowMessage: (String) -> Unit
) {
    val scope = rememberCoroutineScope()
    val revealedSecrets = remember { mutableStateMapOf<VaultUuid, SecretChars>() }
    var isDisposed by remember { mutableStateOf(false) }

    // CRITICAL MEMORY HYGIENE: Zero all revealed generator history SecretChars immediately on close.
    DisposableEffect(Unit) {
        onDispose {
            isDisposed = true
            revealedSecrets.values.forEach { it.close() }
            revealedSecrets.clear()
        }
    }

    SecureModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            verticalArrangement = Arrangement.spacedBy(12.dp),
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = 560.dp)
                .padding(horizontal = 20.dp, vertical = 8.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Generator History",
                        style = MaterialTheme.typography.titleLarge
                    )
                    Text(
                        text = "Encrypted inside your vault \u2022 max 20 items, auto-pruned after 30 days",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                IconButton(onClick = onDismiss) {
                    Icon(DeadboltIcons.Close, contentDescription = "Close history")
                }
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            if (historyItems.isEmpty()) {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 32.dp)
                ) {
                    Text(
                        text = "No generated secrets recorded yet.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            } else {
                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.weight(1f, fill = false)
                ) {
                    items(historyItems, key = { it.id.toHexString() }) { item ->
                        val revealed = revealedSecrets[item.id]
                        val modeLabel = if (item.mode == GeneratorMode.PASSPHRASE.name) {
                            "Passphrase"
                        } else {
                            "Password"
                        }
                        Surface(
                            color = MaterialTheme.colorScheme.surfaceContainerHigh,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                                modifier = Modifier.padding(12.dp)
                            ) {
                                Text(
                                    text = "$modeLabel \u2022 ${item.entropyBits.toInt()} bits \u2022 " +
                                        formatLocalBackupTimestamp(item.createdAtEpochSeconds),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Box(modifier = Modifier.weight(1f)) {
                                        if (revealed != null && !revealed.isDestroyed) {
                                            ColorCodedSecretText(
                                                secret = revealed,
                                                revealed = true,
                                                style = DeadboltTypography.secretMonospace
                                            )
                                        } else {
                                            Text(
                                                text = SecretMasking.FIXED_SECRET_MASK,
                                                style = DeadboltTypography.secretMonospace,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                    }
                                    IconButton(
                                        onClick = {
                                            val existing = revealedSecrets.remove(item.id)
                                            if (existing != null) {
                                                existing.close()
                                            } else {
                                                scope.launch {
                                                    val loaded = container.sessionManager.readGeneratorHistorySecret(item.id)
                                                    if (loaded != null) {
                                                        if (!isActive || isDisposed) {
                                                            loaded.close()
                                                        } else {
                                                            revealedSecrets.put(item.id, loaded)?.close()
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    ) {
                                        Icon(
                                            imageVector = if (revealed != null) {
                                                DeadboltIcons.VisibilityOff
                                            } else {
                                                DeadboltIcons.Visibility
                                            },
                                            contentDescription = "Toggle reveal"
                                        )
                                    }
                                    IconButton(
                                        onClick = {
                                            scope.launch {
                                                container.sessionManager.copyGeneratorHistoryItem(item.id)
                                            }
                                        }
                                    ) {
                                        Icon(DeadboltIcons.ContentCopy, contentDescription = "Copy secret")
                                    }
                                }
                            }
                        }
                    }
                }

                Row(
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    TextButton(
                        onClick = {
                            scope.launch {
                                revealedSecrets.values.forEach { it.close() }
                                revealedSecrets.clear()
                                container.sessionManager.clearGeneratorHistory()
                                    .onSuccess { onShowMessage("Generator history cleared.") }
                                    .onFailure { onShowMessage(it.message ?: "Failed to clear history.") }
                            }
                        }
                    ) {
                        Text("Clear History", color = MaterialTheme.colorScheme.error)
                    }
                    Button(
                        onClick = onDismiss,
                        colors = deadboltPrimaryButtonColors(),
                        shape = RoundedCornerShape(12.dp)
                    ) {
                        Text("Done")
                    }
                }
            }

            Spacer(Modifier.height(8.dp))
        }
    }
}
