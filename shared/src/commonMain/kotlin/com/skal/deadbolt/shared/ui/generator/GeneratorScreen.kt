package com.skal.deadbolt.shared.ui.generator

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import com.skal.deadbolt.shared.session.VaultSessionState
import com.skal.deadbolt.shared.ui.components.ColorCodedSecretText
import com.skal.deadbolt.shared.ui.components.SecureDialog
import com.skal.deadbolt.shared.ui.components.TimestampFormatter
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
import com.skal.deadbolt.shared.ui.theme.DeadboltThemeTokens
import com.skal.deadbolt.shared.ui.theme.DeadboltTypography
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlin.math.roundToInt

@Composable
fun GeneratorScreen(
    container: DeadboltAppContainer,
    unlockedState: VaultSessionState.Unlocked,
    onCopyAndSaveAsNewEntry: (SecretChars) -> Unit,
    onShowMessage: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    var showHistoryDialog by remember { mutableStateOf(false) }

    GeneratorControlsBody(
        container = container,
        historyCount = unlockedState.generatorHistory.size,
        onOpenHistory = { showHistoryDialog = true },
        primaryActionLabel = "Copy & Save New Entry",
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
                        onShowMessage("Copied to clipboard (auto-wipes in 30s) & saved to encrypted history.")
                    }.onFailure { err ->
                        onShowMessage(
                            "Copied to clipboard (auto-wipes in 30s), but history was not saved: " +
                                (err.message ?: "Vault locked.")
                        )
                    }
                } finally {
                    detached.close()
                }
            }
            if (job.isCancelled) {
                detached.close()
                onShowMessage("Copied to clipboard (auto-wipes in 30s).")
            }
        },
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
    )

    if (showHistoryDialog) {
        GeneratorHistoryDialog(
            container = container,
            historyItems = unlockedState.generatorHistory,
            onDismiss = { showHistoryDialog = false },
            onShowMessage = onShowMessage
        )
    }
}

private fun detachGeneratedSecret(generated: GeneratedSecret): GeneratedSecret = GeneratedSecret(
    secret = SecretChars.adopt(generated.secret.copyChars()),
    mode = generated.mode,
    entropyBits = generated.entropyBits,
    strengthTier = generated.strengthTier,
    createdAtEpochSeconds = generated.createdAtEpochSeconds
)

/**
 * Inline CSPRNG generator presented inside Step 5A's [SecureDialog] (`FLAG_SECURE` enforced)
 * for direct insertion into `EntryEditorScreen`'s password field.
 */
@Composable
fun InlineGeneratorDialog(
    container: DeadboltAppContainer,
    onDismiss: () -> Unit,
    onUseSecret: (GeneratedSecret) -> Unit
) {
    SecureDialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 6.dp,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = 640.dp)
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "Generate Secret",
                        style = MaterialTheme.typography.titleLarge
                    )
                    IconButton(onClick = onDismiss) {
                        Icon(DeadboltIcons.Close, contentDescription = "Close generator")
                    }
                }

                GeneratorControlsBody(
                    container = container,
                    historyCount = null,
                    onOpenHistory = null,
                    primaryActionLabel = "Use Password",
                    onPrimaryAction = { generated ->
                        onUseSecret(detachGeneratedSecret(generated))
                    },
                    secondaryActionLabel = "Cancel",
                    onSecondaryAction = { onDismiss() }
                )
            }
        }
    }
}

@Composable
private fun GeneratorControlsBody(
    container: DeadboltAppContainer,
    historyCount: Int?,
    onOpenHistory: (() -> Unit)?,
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

    Column(
        verticalArrangement = Arrangement.spacedBy(14.dp),
        modifier = modifier
    ) {
        // Hero Generated Secret Display Card
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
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
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        if (onOpenHistory != null && historyCount != null) {
                            TextButton(onClick = onOpenHistory) {
                                Icon(
                                    imageVector = DeadboltIcons.History,
                                    contentDescription = null,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(Modifier.width(4.dp))
                                Text("History ($historyCount)")
                            }
                        }
                        IconButton(onClick = { regenerate() }) {
                            Icon(
                                imageVector = DeadboltIcons.Refresh,
                                contentDescription = "Regenerate secret"
                            )
                        }
                    }
                }

                Surface(
                    color = MaterialTheme.colorScheme.surfaceVariant,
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
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(primaryActionLabel)
                    }
                    OutlinedButton(
                        onClick = { onSecondaryAction(currentSecret) }
                    ) {
                        Text(secondaryActionLabel)
                    }
                }
            }
        }

        // Mode Switcher
        Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            FilterChip(
                selected = mode == GeneratorMode.RANDOM_PASSWORD,
                onClick = {
                    mode = GeneratorMode.RANDOM_PASSWORD
                    regenerate(GeneratorMode.RANDOM_PASSWORD)
                },
                label = { Text("Random Password") },
                modifier = Modifier.weight(1f)
            )
            FilterChip(
                selected = mode == GeneratorMode.PASSPHRASE,
                onClick = {
                    mode = GeneratorMode.PASSPHRASE
                    regenerate(GeneratorMode.PASSPHRASE)
                },
                label = { Text("Diceware Passphrase") },
                modifier = Modifier.weight(1f)
            )
        }

        // Quick Presets Row
        Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
        ) {
            OutlinedButton(
                onClick = {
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
            ) { Text("Standard Login (20)") }

            OutlinedButton(
                onClick = {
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
            ) { Text("Max Strength (32)") }

            OutlinedButton(
                onClick = {
                    mode = GeneratorMode.PASSPHRASE
                    wordCount = 6
                    separator = '-'
                    casing = PassphraseCasing.LOWERCASE
                    includeNumber = false
                    regenerate(GeneratorMode.PASSPHRASE)
                }
            ) { Text("Memorable (6 words)") }

            OutlinedButton(
                onClick = {
                    mode = GeneratorMode.PASSPHRASE
                    wordCount = 7
                    separator = '-'
                    casing = PassphraseCasing.LOWERCASE
                    includeNumber = false
                    regenerate(GeneratorMode.PASSPHRASE)
                }
            ) { Text("Master (7 words)") }
        }

        // Mode-Specific Controls Card
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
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
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Length", style = MaterialTheme.typography.titleSmall)
                        Text(
                            text = "${length.roundToInt()} characters",
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                    Slider(
                        value = length,
                        onValueChange = {
                            length = it
                            regenerate()
                        },
                        valueRange = 8f..64f
                    )

                    GeneratorToggleRow(
                        label = "Uppercase (A-Z)",
                        checked = includeUppercase,
                        onCheckedChange = { checked ->
                            if (checked || canDisableClass(includeUppercase)) {
                                includeUppercase = checked
                                regenerate()
                            }
                        }
                    )
                    GeneratorToggleRow(
                        label = "Lowercase (a-z)",
                        checked = includeLowercase,
                        onCheckedChange = { checked ->
                            if (checked || canDisableClass(includeLowercase)) {
                                includeLowercase = checked
                                regenerate()
                            }
                        }
                    )
                    GeneratorToggleRow(
                        label = "Digits (0-9)",
                        checked = includeDigits,
                        onCheckedChange = { checked ->
                            if (checked || canDisableClass(includeDigits)) {
                                includeDigits = checked
                                regenerate()
                            }
                        }
                    )
                    GeneratorToggleRow(
                        label = "Symbols (!@#\$...)",
                        checked = includeSymbols,
                        onCheckedChange = { checked ->
                            if (checked || canDisableClass(includeSymbols)) {
                                includeSymbols = checked
                                regenerate()
                            }
                        }
                    )
                    GeneratorToggleRow(
                        label = "Exclude ambiguous (0, O, 1, l, I)",
                        checked = excludeAmbiguous,
                        onCheckedChange = {
                            excludeAmbiguous = it
                            regenerate()
                        }
                    )

                    if (includeSymbols) {
                        OutlinedTextField(
                            value = customSymbolsInput,
                            onValueChange = { next ->
                                customSymbolsInput = next.filter { ch -> ch.code in 0x21..0x7E }
                                regenerate()
                            },
                            label = { Text("Custom Symbol Set (Optional)") },
                            placeholder = { Text("Leave blank for default symbols") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                } else {
                    Row(
                        horizontalArrangement = Arrangement.SpaceBetween,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Word Count (EFF 7,776-word list)", style = MaterialTheme.typography.titleSmall)
                        Text(
                            text = "$wordCount words",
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
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.horizontalScroll(rememberScrollState())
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
                                label = { Text(label) }
                            )
                        }
                    }

                    Text("Word Casing", style = MaterialTheme.typography.labelLarge)
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.horizontalScroll(rememberScrollState())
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
                                label = { Text(label) }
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
        shape = RoundedCornerShape(8.dp)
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
fun GeneratorHistoryDialog(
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

    SecureDialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 6.dp,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = 560.dp)
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.padding(18.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Encrypted Generator History",
                            style = MaterialTheme.typography.titleMedium
                        )
                        Text(
                            text = "Stored inside your encrypted KDBX vault (max 20 items, auto-pruned after 30 days).",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    IconButton(onClick = onDismiss) {
                        Icon(DeadboltIcons.Close, contentDescription = "Close history")
                    }
                }

                HorizontalDivider()

                if (historyItems.isEmpty()) {
                    Box(
                        contentAlignment = Alignment.Center,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 28.dp)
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
                            Surface(
                                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(
                                    verticalArrangement = Arrangement.spacedBy(6.dp),
                                    modifier = Modifier.padding(12.dp)
                                ) {
                                    Text(
                                        text = "${item.mode.replace('_', ' ')} \u2022 ${item.entropyBits.toInt()} bits \u2022 " +
                                            TimestampFormatter.formatDateTimeUtc(item.createdAtEpochSeconds),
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
                                                    text = "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022",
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
                        Button(onClick = onDismiss) {
                            Text("Done")
                        }
                    }
                }
            }
        }
    }
}
