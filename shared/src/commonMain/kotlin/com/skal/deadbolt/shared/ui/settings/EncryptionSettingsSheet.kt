package com.skal.deadbolt.shared.ui.settings

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.skal.deadbolt.core.crypto.primitives.Argon2Variant
import com.skal.deadbolt.core.vault.kdbx.KdbxCipher
import com.skal.deadbolt.core.vault.kdbx.KdbxCompression
import com.skal.deadbolt.core.vault.kdbx.KdbxWriteOptions
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import com.skal.deadbolt.shared.session.KdfPreset
import com.skal.deadbolt.shared.session.VaultSessionState
import com.skal.deadbolt.shared.ui.components.DisplayFormatting
import com.skal.deadbolt.shared.ui.components.SecureModalBottomSheet
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
import com.skal.deadbolt.shared.ui.theme.DeadboltThemeTokens
import com.skal.deadbolt.shared.ui.theme.deadboltPrimaryButtonColors
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun EncryptionSettingsSheet(
    container: DeadboltAppContainer,
    unlockedState: VaultSessionState.Unlocked,
    onDismiss: () -> Unit,
    onShowMessage: (String) -> Unit
) {
    val scope = rememberCoroutineScope()
    val currentOptions = unlockedState.writeOptions
    val initialPreset = remember(currentOptions) { KdfPreset.fromParams(currentOptions.kdfParams) }

    var selectedCipher by remember(currentOptions) { mutableStateOf(currentOptions.cipher) }
    var selectedCompression by remember(currentOptions) { mutableStateOf(currentOptions.compression) }
    var selectedPreset by remember(currentOptions) { mutableStateOf(initialPreset) }

    var isBenchmarking by remember { mutableStateOf(false) }
    var lastBenchmarkMs by remember { mutableStateOf<Long?>(null) }
    var isSaving by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }

    val activeKdfParams = selectedPreset?.toArgon2Params() ?: currentOptions.kdfParams
    val secColors = DeadboltThemeTokens.securityColors

    SecureModalBottomSheet(
        onDismissRequest = { if (!isSaving) onDismiss() },
        dismissOnBackPress = !isSaving
    ) {
        Column(
            verticalArrangement = Arrangement.spacedBy(14.dp),
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 8.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = "Encryption & KDF Settings",
                    style = MaterialTheme.typography.titleLarge
                )
                IconButton(onClick = onDismiss, enabled = !isSaving) {
                    Icon(DeadboltIcons.Close, contentDescription = "Close")
                }
            }

            // Cipher selection
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    text = "Outer Vault Cipher",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                val ciphers = listOf(
                    KdbxCipher.CHACHA20 to "ChaCha20",
                    KdbxCipher.AES_256_CBC to "AES-256-CBC"
                )
                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    ciphers.forEachIndexed { idx, (cipher, label) ->
                        SegmentedButton(
                            selected = selectedCipher == cipher,
                            enabled = !isSaving,
                            onClick = { selectedCipher = cipher },
                            shape = SegmentedButtonDefaults.itemShape(idx, ciphers.size),
                            icon = {},
                            label = {
                                Text(text = label, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                        )
                    }
                }
            }

            // Compression selection
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    text = "Payload Compression",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                val compressions = listOf(
                    KdbxCompression.GZIP to "GZip",
                    KdbxCompression.NONE to "None"
                )
                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    compressions.forEachIndexed { idx, (comp, label) ->
                        SegmentedButton(
                            selected = selectedCompression == comp,
                            enabled = !isSaving,
                            onClick = { selectedCompression = comp },
                            shape = SegmentedButtonDefaults.itemShape(idx, compressions.size),
                            icon = {},
                            label = {
                                Text(text = label, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                        )
                    }
                }
            }

            // Argon2id KDF Presets
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Key Derivation (Argon2id)",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                if (selectedPreset == null) {
                    val customKdf = currentOptions.kdfParams
                    val variantLabel = when (customKdf.variant) {
                        Argon2Variant.ARGON2_ID -> "Argon2id"
                        Argon2Variant.ARGON2_D -> "Argon2d"
                    }
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = "Preserving custom KDBX parameters: $variantLabel " +
                                "(${customKdf.memoryKiB / 1024} MiB, ${customKdf.iterations} iter, " +
                                "${DisplayFormatting.formatLanes(customKdf.parallelism)})",
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(12.dp)
                        )
                    }
                }

                KdfPreset.entries.forEach { preset ->
                    val isSelected = selectedPreset == preset
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = if (isSelected) {
                            MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f)
                        } else {
                            MaterialTheme.colorScheme.surfaceContainerHigh
                        },
                        border = BorderStroke(
                            width = if (isSelected) 1.5.dp else 1.dp,
                            color = if (isSelected) {
                                MaterialTheme.colorScheme.primary
                            } else {
                                MaterialTheme.colorScheme.outlineVariant
                            }
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable(enabled = !isSaving) {
                                selectedPreset = preset
                                lastBenchmarkMs = null
                            }
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp)
                        ) {
                            RadioButton(
                                selected = isSelected,
                                onClick = null
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = preset.label,
                                    style = MaterialTheme.typography.bodyMedium
                                )
                                Text(
                                    text = preset.description,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (preset.iosAutoFillSafe) {
                                        MaterialTheme.colorScheme.onSurfaceVariant
                                    } else {
                                        secColors.warningAccent
                                    }
                                )
                            }
                        }
                    }
                }
            }

            // Local Argon2 Benchmark
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                OutlinedButton(
                    enabled = !isBenchmarking && !isSaving,
                    onClick = {
                        isBenchmarking = true
                        errorMessage = null
                        scope.launch {
                            val res = container.sessionManager.benchmarkKdfMillis(activeKdfParams)
                            isBenchmarking = false
                            res.onSuccess { ms -> lastBenchmarkMs = ms }
                                .onFailure { err -> errorMessage = err.message ?: "Benchmark failed." }
                        }
                    },
                    shape = RoundedCornerShape(12.dp)
                ) {
                    if (isBenchmarking) {
                        CircularProgressIndicator(strokeWidth = 2.dp, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Benchmarking...")
                    } else {
                        Text("Benchmark on Device")
                    }
                }

                lastBenchmarkMs?.let { ms ->
                    Text(
                        text = "Unlock time: ~${ms} ms",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            if (errorMessage != null) {
                Text(
                    text = errorMessage.orEmpty(),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }

            Row(
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth()
            ) {
                TextButton(onClick = onDismiss, enabled = !isSaving) {
                    Text("Cancel")
                }
                Spacer(Modifier.width(8.dp))
                Button(
                    enabled = !isSaving,
                    onClick = {
                        isSaving = true
                        errorMessage = null
                        val updatedOptions = KdbxWriteOptions(
                            cipher = selectedCipher,
                            compression = selectedCompression,
                            kdfParams = activeKdfParams
                        )
                        scope.launch {
                            val res = container.sessionManager.updateEncryptionOptions(updatedOptions)
                            isSaving = false
                            res.onSuccess {
                                onShowMessage("Vault re-encrypted with updated cipher & KDF parameters.")
                                onDismiss()
                            }.onFailure { err ->
                                errorMessage = err.message ?: "Failed to update encryption settings."
                            }
                        }
                    },
                    colors = deadboltPrimaryButtonColors(),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    if (isSaving) {
                        CircularProgressIndicator(strokeWidth = 2.dp, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Re-encrypting...")
                    } else {
                        Text("Apply & Re-encrypt")
                    }
                }
            }

            Spacer(Modifier.height(8.dp))
        }
    }
}
