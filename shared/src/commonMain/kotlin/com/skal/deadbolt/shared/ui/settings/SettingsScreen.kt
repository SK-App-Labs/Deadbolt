package com.skal.deadbolt.shared.ui.settings

import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import com.skal.deadbolt.core.crypto.envelope.SecretKey128
import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.generator.GeneratorPresets
import com.skal.deadbolt.core.generator.strength.PasswordStrengthEvaluator
import com.skal.deadbolt.core.generator.strength.PasswordStrengthReport
import com.skal.deadbolt.core.platform.biometrics.BiometricAvailability
import com.skal.deadbolt.core.platform.biometrics.BiometricResult
import com.skal.deadbolt.core.platform.storage.DocumentExportResult
import com.skal.deadbolt.core.platform.storage.KeyFileImportResult
import com.skal.deadbolt.core.vault.kdbx.KdbxCipher
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import com.skal.deadbolt.shared.session.ChangeCredentialsResult
import com.skal.deadbolt.shared.session.VaultSessionManager
import com.skal.deadbolt.shared.session.VaultSessionState
import com.skal.deadbolt.shared.ui.components.ColorCodedSecretText
import com.skal.deadbolt.shared.ui.components.PasswordStrengthMeter
import com.skal.deadbolt.shared.ui.components.SecretPasswordField
import com.skal.deadbolt.shared.ui.components.SecureDialog
import com.skal.deadbolt.shared.ui.components.TimestampFormatter
import com.skal.deadbolt.shared.ui.components.ZeroNetworkBadge
import com.skal.deadbolt.shared.ui.components.contentEqualsSecret
import com.skal.deadbolt.shared.ui.components.contentEqualsSecretChars
import com.skal.deadbolt.shared.ui.components.extractSecretChars
import com.skal.deadbolt.shared.ui.components.replaceFromCharArray
import com.skal.deadbolt.shared.ui.components.wipeAndClear
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
import com.skal.deadbolt.shared.ui.theme.DeadboltThemeTokens
import com.skal.deadbolt.shared.ui.theme.DeadboltTypography
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch

@Composable
fun SettingsScreen(
    container: DeadboltAppContainer,
    unlockedState: VaultSessionState.Unlocked,
    onShowMessage: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val scope = rememberCoroutineScope()
    val biometricAvailability = remember(unlockedState.hardwareTier) {
        container.sessionManager.checkBiometricAvailability()
    }
    var isExportingBackup by remember { mutableStateOf(false) }
    var isImportingBackup by remember { mutableStateOf(false) }
    var isTogglingBiometric by remember { mutableStateOf(false) }
    var showEmergencyKitDialog by remember { mutableStateOf(false) }
    var showChangeCredentialsDialog by remember { mutableStateOf(false) }

    val snapshot = unlockedState.vaultSnapshot
    val backup = unlockedState.backupState
    val autoLock = unlockedState.autoLockConfig
    val kdf = container.sessionManager.writeOptions.kdfParams
    val secColors = DeadboltThemeTokens.securityColors

    Column(
        verticalArrangement = Arrangement.spacedBy(16.dp),
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
    ) {
        // 1. Trust & Vault Status Card
        ZeroNetworkBadge(hardwareTier = unlockedState.hardwareTier)

        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.padding(18.dp)
            ) {
                Text(
                    text = "Vault Status",
                    style = MaterialTheme.typography.titleMedium
                )
                Text(
                    text = "${snapshot.databaseName} \u2022 ${snapshot.entryCount} entries \u2022 ${snapshot.recycleBinCount} in Recycle Bin",
                    style = MaterialTheme.typography.bodyMedium
                )
                val cipherLabel = when (container.sessionManager.writeOptions.cipher) {
                    KdbxCipher.CHACHA20 -> "ChaCha20"
                    KdbxCipher.AES_256_CBC -> "AES-256-CBC"
                }
                Text(
                    text = "Encryption: KDBX 4.1 \u2022 Argon2id (${kdf.memoryKiB / 1024} MiB, ${kdf.iterations} iter, ${kdf.parallelism} lanes) \u2022 $cipherLabel",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = "Biometric Hardware: ${unlockedState.hardwareTier?.name ?: "Disabled"}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        // 2. Backup & Recovery Card
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier.padding(18.dp)
            ) {
                Text(
                    text = "Backup & Recovery",
                    style = MaterialTheme.typography.titleMedium
                )
                Surface(
                    color = if (backup.changesSinceLastExport > 0) {
                        secColors.warningContainer
                    } else {
                        secColors.verifiedContainer
                    },
                    contentColor = if (backup.changesSinceLastExport > 0) {
                        secColors.onWarningContainer
                    } else {
                        secColors.onVerifiedContainer
                    },
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        verticalArrangement = Arrangement.spacedBy(2.dp),
                        modifier = Modifier.padding(12.dp)
                    ) {
                        Text(
                            text = if (backup.changesSinceLastExport > 0) {
                                "${backup.changesSinceLastExport} unbacked change(s)"
                            } else {
                                "Encrypted backup is up to date"
                            },
                            style = MaterialTheme.typography.labelLarge
                        )
                        val lastFileName = backup.lastExportFileName
                        val lastExportEpoch = backup.lastExportEpochSeconds
                        if (lastFileName != null && lastExportEpoch != null) {
                            Text(
                                text = "Last export: $lastFileName on ${TimestampFormatter.formatDateTimeUtc(lastExportEpoch)}",
                                style = MaterialTheme.typography.labelSmall
                            )
                        }
                    }
                }

                Button(
                    onClick = {
                        if (isExportingBackup) return@Button
                        isExportingBackup = true
                        scope.launch {
                            val res = container.sessionManager.exportBackupViaSaf()
                            isExportingBackup = false
                            when (res) {
                                is DocumentExportResult.Success ->
                                    onShowMessage("Exported encrypted backup: ${res.displayName}")
                                DocumentExportResult.Cancelled ->
                                    onShowMessage("Backup export cancelled.")
                                is DocumentExportResult.Error ->
                                    onShowMessage(res.message)
                            }
                        }
                    },
                    enabled = !isExportingBackup,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(DeadboltIcons.Backup, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(if (isExportingBackup) "Exporting..." else "Export Encrypted Backup (.kdbx)")
                }

                OutlinedButton(
                    onClick = {
                        if (isImportingBackup) return@OutlinedButton
                        isImportingBackup = true
                        scope.launch {
                            val res = container.sessionManager.pickBackupForImportViaSaf()
                            isImportingBackup = false
                            res.onFailure { err ->
                                onShowMessage(err.message ?: "Import cancelled.")
                            }
                        }
                    },
                    enabled = !isImportingBackup,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(DeadboltIcons.Merge, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(if (isImportingBackup) "Opening Picker..." else "Import & Merge Backup (.kdbx)")
                }

                OutlinedButton(
                    onClick = { showEmergencyKitDialog = true },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(DeadboltIcons.Download, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Export Printable Emergency Kit PDF")
                }
            }
        }

        // 3. Security & Auto-Lock Card
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier.padding(18.dp)
            ) {
                Text(
                    text = "Security & Auto-Lock",
                    style = MaterialTheme.typography.titleMedium
                )

                // Biometric Unlock Toggle
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Hardware Biometric Unlock", style = MaterialTheme.typography.bodyLarge)
                        Text(
                            text = when {
                                unlockedState.hardwareTier != null ->
                                    "Active via ${unlockedState.hardwareTier.name} (invalidates on new biometrics)"
                                biometricAvailability == BiometricAvailability.READY ->
                                    "Store hardware-wrapped vault key for fast unlock"
                                else ->
                                    "Unavailable (${biometricAvailability.name.lowercase().replace('_', ' ')})"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = unlockedState.hardwareTier != null,
                        enabled = !isTogglingBiometric && (
                            unlockedState.hardwareTier != null ||
                                biometricAvailability == BiometricAvailability.READY
                            ),
                        onCheckedChange = { enable ->
                            isTogglingBiometric = true
                            scope.launch {
                                if (enable) {
                                    val res = container.sessionManager.enableBiometrics()
                                    isTogglingBiometric = false
                                    when (res) {
                                        is BiometricResult.Success ->
                                            onShowMessage("Biometric unlock enabled (${res.value.name}).")
                                        BiometricResult.Cancelled ->
                                            onShowMessage("Biometric enrollment cancelled.")
                                        BiometricResult.KeyPermanentlyInvalidated ->
                                            onShowMessage("Biometric key invalidated. Try enabling again.")
                                        is BiometricResult.Lockout ->
                                            onShowMessage("Biometric sensor temporarily locked out.")
                                        is BiometricResult.HardwareUnavailable ->
                                            onShowMessage(res.reason)
                                        is BiometricResult.Error ->
                                            onShowMessage(res.message)
                                    }
                                } else {
                                    container.sessionManager.disableBiometrics()
                                    isTogglingBiometric = false
                                    onShowMessage("Biometric unlock disabled & hardware key deleted.")
                                }
                            }
                        }
                    )
                }

                HorizontalDivider()

                // Idle Timeout Selector
                Text("Auto-Lock Idle Timeout", style = MaterialTheme.typography.labelLarge)
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.horizontalScroll(rememberScrollState())
                ) {
                    val timeoutOptions = listOf(
                        30 to "30s",
                        60 to "1 min",
                        120 to "2 min",
                        300 to "5 min",
                        600 to "10 min",
                        0 to "Never"
                    )
                    timeoutOptions.forEach { (seconds, label) ->
                        FilterChip(
                            selected = autoLock.idleTimeoutSeconds == seconds,
                            onClick = {
                                scope.launch {
                                    container.sessionManager.updateAutoLockConfig(
                                        autoLock.copy(idleTimeoutSeconds = seconds)
                                    )
                                }
                            },
                            label = { Text(label) }
                        )
                    }
                }

                // Background & Screen-Off Lock Toggles
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Lock on App Background", style = MaterialTheme.typography.bodyMedium)
                        Text(
                            text = "Wipe decrypted RAM immediately when switching apps",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = autoLock.lockOnBackground,
                        onCheckedChange = { checked ->
                            scope.launch {
                                container.sessionManager.updateAutoLockConfig(
                                    autoLock.copy(lockOnBackground = checked)
                                )
                            }
                        }
                    )
                }

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Lock on Screen Off", style = MaterialTheme.typography.bodyMedium)
                        Text(
                            text = "Always lock immediately when the display turns off",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = autoLock.lockOnScreenOff,
                        onCheckedChange = { checked ->
                            scope.launch {
                                container.sessionManager.updateAutoLockConfig(
                                    autoLock.copy(lockOnScreenOff = checked)
                                )
                            }
                        }
                    )
                }

                HorizontalDivider()

                OutlinedButton(
                    onClick = { showChangeCredentialsDialog = true },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(DeadboltIcons.Key, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Change Master Password / Keys")
                }

                OutlinedButton(
                    onClick = {
                        scope.launch { container.sessionManager.lockNow() }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(DeadboltIcons.Lock, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Lock Vault & Wipe RAM Now")
                }
            }
        }

        // 4. About / Security Architecture Card
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(6.dp),
                modifier = Modifier.padding(18.dp)
            ) {
                Text(
                    text = "Security Architecture",
                    style = MaterialTheme.typography.titleMedium
                )
                Text(
                    text = "\u2022 Zero Network Permissions: Deadbolt holds no INTERNET permission and sends zero telemetry.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = "\u2022 Open Standard Format: Standard KDBX 4.1 vault compatible with KeePassXC & KeePassDX.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = "\u2022 Hardened Device Isolation: FLAG_SECURE blocks screenshots/recents; OS cloud backup disabled; crash-safe atomic writes.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }

    if (showEmergencyKitDialog) {
        EmergencyKitExportDialog(
            container = container,
            onDismiss = { showEmergencyKitDialog = false },
            onShowMessage = onShowMessage
        )
    }

    if (showChangeCredentialsDialog) {
        ChangeMasterCredentialsDialog(
            container = container,
            biometricReady = biometricAvailability == BiometricAvailability.READY,
            biometricsCurrentlyEnabled = unlockedState.hardwareTier != null,
            onDismiss = { showChangeCredentialsDialog = false },
            onSuccess = { changeRes ->
                showChangeCredentialsDialog = false
                val bioNote = changeRes.biometricWarning?.let { " $it" }.orEmpty()
                onShowMessage("Master credentials updated.$bioNote Remember to export a fresh backup & Emergency Kit.")
            }
        )
    }
}

@Composable
private fun EmergencyKitExportDialog(
    container: DeadboltAppContainer,
    onDismiss: () -> Unit,
    onShowMessage: (String) -> Unit
) {
    val scope = rememberCoroutineScope()
    val secretKeyState = remember { TextFieldState() }
    var backupLocationHint by remember {
        mutableStateOf(VaultSessionManager.DEFAULT_BACKUP_LOCATION_HINT)
    }
    var isExporting by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }

    DisposableEffect(Unit) {
        onDispose { secretKeyState.wipeAndClear() }
    }

    SecureDialog(
        onDismissRequest = { if (!isExporting) onDismiss() },
        dismissOnBackPress = !isExporting,
        dismissOnClickOutside = !isExporting
    ) {
        Surface(
            shape = RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 6.dp,
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(20.dp)
            ) {
                Text(
                    text = "Export Printable Emergency Kit PDF",
                    style = MaterialTheme.typography.titleLarge
                )
                Text(
                    text = "Generates a printable offline recovery sheet with vault metadata, KDF parameters, recovery instructions, and a handwritten space for your Master Password. Your Master Password is NEVER printed on the PDF.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                SecretPasswordField(
                    state = secretKeyState,
                    label = "Optional 128-bit Secret Key to Print (DB1-...)",
                    placeholder = "Leave blank if you do not use a Secret Key",
                    enabled = !isExporting,
                    wipeOnDispose = false
                )

                OutlinedTextField(
                    value = backupLocationHint,
                    onValueChange = { backupLocationHint = it },
                    label = { Text("Backup Storage Location Hint") },
                    singleLine = true,
                    enabled = !isExporting,
                    modifier = Modifier.fillMaxWidth()
                )

                if (errorMessage != null) {
                    Text(
                        text = errorMessage.orEmpty(),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error
                    )
                }

                Row(
                    horizontalArrangement = Arrangement.End,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    TextButton(onClick = onDismiss, enabled = !isExporting) { Text("Cancel") }
                    Spacer(Modifier.width(8.dp))
                    Button(
                        onClick = {
                            if (isExporting) return@Button
                            errorMessage = null
                            isExporting = true
                            scope.launch {
                                var formattedKeyToInclude: SecretChars? = null
                                try {
                                    if (secretKeyState.text.isNotEmpty()) {
                                        val raw = secretKeyState.extractSecretChars(clearAfter = false)
                                        formattedKeyToInclude = try {
                                            SecretKey128.parse(raw).use { parsed ->
                                                SecretKey128.format(parsed)
                                            }
                                        } catch (e: IllegalArgumentException) {
                                            errorMessage = e.message ?: "Invalid Secret Key format."
                                            return@launch
                                        } finally {
                                            raw.close()
                                        }
                                    }

                                    val res = container.sessionManager.exportEmergencyKitPdf(
                                        secretKeyToInclude = formattedKeyToInclude,
                                        backupLocationHint = backupLocationHint
                                    )
                                    formattedKeyToInclude = null
                                    when (res) {
                                        is DocumentExportResult.Success -> {
                                            secretKeyState.wipeAndClear()
                                            onShowMessage("Emergency Kit PDF exported: ${res.displayName}")
                                            onDismiss()
                                        }
                                        DocumentExportResult.Cancelled -> {
                                            onShowMessage("Emergency Kit export cancelled.")
                                        }
                                        is DocumentExportResult.Error -> {
                                            errorMessage = res.message
                                        }
                                    }
                                } finally {
                                    formattedKeyToInclude?.close()
                                    isExporting = false
                                }
                            }
                        },
                        enabled = !isExporting
                    ) {
                        Text(if (isExporting) "Exporting..." else "Save PDF")
                    }
                }
            }
        }
    }
}

@Composable
private fun ChangeMasterCredentialsDialog(
    container: DeadboltAppContainer,
    biometricReady: Boolean,
    biometricsCurrentlyEnabled: Boolean,
    onDismiss: () -> Unit,
    onSuccess: (ChangeCredentialsResult) -> Unit
) {
    val scope = rememberCoroutineScope()
    val currentPasswordState = remember { TextFieldState() }
    val currentSecretKeyState = remember { TextFieldState() }
    var currentKeyFileBytes by remember { mutableStateOf<SecretBytes?>(null) }
    var currentKeyFileName by remember { mutableStateOf<String?>(null) }

    val newPasswordState = remember { TextFieldState() }
    val confirmPasswordState = remember { TextFieldState() }
    val newSecretKeyState = remember { TextFieldState() }
    var newKeyFileBytes by remember { mutableStateOf<SecretBytes?>(null) }
    var newKeyFileName by remember { mutableStateOf<String?>(null) }

    var generatedNewPasswordPreview by remember { mutableStateOf<SecretChars?>(null) }
    var generatedNewSecretKeyPreview by remember { mutableStateOf<SecretChars?>(null) }
    var confirmedRecordedOffline by remember { mutableStateOf(false) }
    var isExportingKit by remember { mutableStateOf(false) }
    var kitExportStatus by remember { mutableStateOf<String?>(null) }

    var showAdvancedFactors by remember { mutableStateOf(false) }
    var rewrapBiometrics by remember { mutableStateOf(biometricsCurrentlyEnabled && biometricReady) }
    var strengthReport by remember { mutableStateOf<PasswordStrengthReport?>(null) }
    var isUpdating by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }

    val requiresOfflineConfirmation = generatedNewPasswordPreview != null || generatedNewSecretKeyPreview != null

    LaunchedEffect(newPasswordState) {
        snapshotFlow {
            val seq = newPasswordState.text
            val report = if (seq.isEmpty()) {
                null
            } else {
                val chars = CharArray(seq.length) { idx -> seq[idx] }
                SecretChars.adopt(chars).use { PasswordStrengthEvaluator.evaluate(it) }
            }
            val matchesPreview = generatedNewPasswordPreview?.let { seq.contentEqualsSecretChars(it) } ?: true
            report to matchesPreview
        }.collectLatest { (report, matchesPreview) ->
            strengthReport = report
            if (!matchesPreview) {
                generatedNewPasswordPreview?.close()
                generatedNewPasswordPreview = null
                if (generatedNewSecretKeyPreview == null) {
                    confirmedRecordedOffline = false
                }
            }
        }
    }

    LaunchedEffect(newSecretKeyState) {
        snapshotFlow {
            val seq = newSecretKeyState.text
            generatedNewSecretKeyPreview?.let { seq.contentEqualsSecretChars(it) } ?: true
        }.collectLatest { matchesPreview ->
            if (!matchesPreview) {
                generatedNewSecretKeyPreview?.close()
                generatedNewSecretKeyPreview = null
                kitExportStatus = null
                if (generatedNewPasswordPreview == null) {
                    confirmedRecordedOffline = false
                }
            }
        }
    }

    // CRITICAL MEMORY HYGIENE: Zero every password, generated preview, & key-file buffer on close.
    DisposableEffect(Unit) {
        onDispose {
            currentPasswordState.wipeAndClear()
            currentSecretKeyState.wipeAndClear()
            newPasswordState.wipeAndClear()
            confirmPasswordState.wipeAndClear()
            newSecretKeyState.wipeAndClear()
            generatedNewPasswordPreview?.close()
            generatedNewPasswordPreview = null
            generatedNewSecretKeyPreview?.close()
            generatedNewSecretKeyPreview = null
            currentKeyFileBytes?.close()
            currentKeyFileBytes = null
            newKeyFileBytes?.close()
            newKeyFileBytes = null
        }
    }

    fun submitChange() {
        if (isUpdating || isExportingKit) return
        errorMessage = null

        if (newPasswordState.text.isEmpty()) {
            errorMessage = "Enter a new Master Password."
            return
        }
        if (!newPasswordState.contentEqualsSecret(confirmPasswordState)) {
            errorMessage = "New Master Password and confirmation do not match."
            return
        }
        if (requiresOfflineConfirmation && !confirmedRecordedOffline) {
            errorMessage = "Confirm that you have recorded the generated credentials offline."
            return
        }

        isUpdating = true
        scope.launch {
            var currentPwd: SecretChars? = null
            var currentSk: SecretBytes? = null
            var newSk: SecretBytes? = null
            var newPwd: SecretChars? = null
            var curKfCopy: SecretBytes? = null
            var newKfCopy: SecretBytes? = null
            try {
                currentPwd = if (currentPasswordState.text.isNotEmpty()) {
                    currentPasswordState.extractSecretChars(clearAfter = false)
                } else {
                    null
                }
                currentSk = if (currentSecretKeyState.text.isNotEmpty()) {
                    val raw = currentSecretKeyState.extractSecretChars(clearAfter = false)
                    try {
                        SecretKey128.parse(raw)
                    } catch (e: IllegalArgumentException) {
                        errorMessage = "Current Secret Key invalid: ${e.message}"
                        return@launch
                    } finally {
                        raw.close()
                    }
                } else {
                    null
                }
                newSk = if (newSecretKeyState.text.isNotEmpty()) {
                    val raw = newSecretKeyState.extractSecretChars(clearAfter = false)
                    try {
                        SecretKey128.parse(raw)
                    } catch (e: IllegalArgumentException) {
                        errorMessage = "New Secret Key invalid: ${e.message}"
                        return@launch
                    } finally {
                        raw.close()
                    }
                } else {
                    null
                }
                newPwd = newPasswordState.extractSecretChars(clearAfter = false)
                curKfCopy = currentKeyFileBytes?.let { SecretBytes.adopt(it.copyBytes()) }
                newKfCopy = newKeyFileBytes?.let { SecretBytes.adopt(it.copyBytes()) }

                val res = container.sessionManager.changeMasterCredentials(
                    currentPassword = currentPwd,
                    currentSecretKey = currentSk,
                    currentKeyFile = curKfCopy,
                    newPassword = newPwd,
                    newSecretKey = newSk,
                    newKeyFile = newKfCopy,
                    rewrapBiometrics = rewrapBiometrics
                )
                // Ownership transferred to changeMasterCredentials, which closes them in finally.
                currentPwd = null
                currentSk = null
                newSk = null
                newPwd = null
                curKfCopy = null
                newKfCopy = null

                res.onSuccess { changeResult ->
                    currentPasswordState.wipeAndClear()
                    currentSecretKeyState.wipeAndClear()
                    newPasswordState.wipeAndClear()
                    confirmPasswordState.wipeAndClear()
                    newSecretKeyState.wipeAndClear()
                    generatedNewPasswordPreview?.close()
                    generatedNewPasswordPreview = null
                    generatedNewSecretKeyPreview?.close()
                    generatedNewSecretKeyPreview = null
                    currentKeyFileBytes?.close()
                    currentKeyFileBytes = null
                    currentKeyFileName = null
                    newKeyFileBytes?.close()
                    newKeyFileBytes = null
                    newKeyFileName = null
                    onSuccess(changeResult)
                }.onFailure { err ->
                    errorMessage = err.message ?: "Failed to update Master Credentials."
                }
            } finally {
                currentPwd?.close()
                currentSk?.close()
                newSk?.close()
                newPwd?.close()
                curKfCopy?.close()
                newKfCopy?.close()
                isUpdating = false
            }
        }
    }

    SecureDialog(
        onDismissRequest = { if (!isUpdating && !isExportingKit) onDismiss() },
        dismissOnBackPress = !isUpdating && !isExportingKit,
        dismissOnClickOutside = !isUpdating && !isExportingKit
    ) {
        Surface(
            shape = RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 6.dp,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = 680.dp)
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(20.dp)
            ) {
                Text(
                    text = "Change Master Credentials",
                    style = MaterialTheme.typography.titleLarge
                )
                Text(
                    text = "Re-encrypts your local KDBX 4.1 vault with a fresh Argon2id salt and composite key.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                SecretPasswordField(
                    state = currentPasswordState,
                    label = "Current Master Password",
                    enabled = !isUpdating,
                    imeAction = ImeAction.Next,
                    wipeOnDispose = false
                )

                HorizontalDivider()

                SecretPasswordField(
                    state = newPasswordState,
                    label = "New Master Password",
                    enabled = !isUpdating,
                    imeAction = ImeAction.Next,
                    wipeOnDispose = false
                )

                OutlinedButton(
                    onClick = {
                        container.secretGenerator
                            .generatePassphrase(GeneratorPresets.MASTER_PASSWORD)
                            .use { generated ->
                                generated.secret.useChars { chars ->
                                    generatedNewPasswordPreview?.close()
                                    generatedNewPasswordPreview = SecretChars.adopt(chars.copyOf())
                                    newPasswordState.replaceFromCharArray(chars)
                                    confirmPasswordState.replaceFromCharArray(chars)
                                    confirmedRecordedOffline = false
                                }
                            }
                    },
                    enabled = !isUpdating,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Generate 7-Word Diceware Master Password")
                }

                val passwordPreview = generatedNewPasswordPreview
                if (passwordPreview != null && !passwordPreview.isDestroyed) {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceVariant,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                            modifier = Modifier.padding(12.dp)
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    text = "Generated Master Password (Record Offline)",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.primary
                                )
                                IconButton(
                                    onClick = {
                                        container.secureClipboard.copySecret(
                                            label = "New Master Password",
                                            secret = passwordPreview
                                        )
                                    },
                                    enabled = !isUpdating
                                ) {
                                    Icon(
                                        imageVector = DeadboltIcons.ContentCopy,
                                        contentDescription = "Copy generated master password"
                                    )
                                }
                            }
                            ColorCodedSecretText(
                                secret = passwordPreview,
                                revealed = true,
                                separator = '-',
                                style = DeadboltTypography.secretMonospace
                            )
                        }
                    }
                }

                PasswordStrengthMeter(report = strengthReport)

                SecretPasswordField(
                    state = confirmPasswordState,
                    label = "Confirm New Master Password",
                    enabled = !isUpdating,
                    imeAction = ImeAction.Done,
                    onKeyboardSubmit = ::submitChange,
                    wipeOnDispose = false
                )

                TextButton(
                    onClick = { showAdvancedFactors = !showAdvancedFactors },
                    enabled = !isUpdating
                ) {
                    Text(
                        if (showAdvancedFactors) {
                            "Hide Secret Key & Key File Options"
                        } else {
                            "Configure Secret Key / Key File"
                        }
                    )
                }

                val hasHiddenFactors = !showAdvancedFactors && (
                    currentSecretKeyState.text.isNotEmpty() ||
                        currentKeyFileBytes != null ||
                        newSecretKeyState.text.isNotEmpty() ||
                        newKeyFileBytes != null
                    )
                if (hasHiddenFactors) {
                    val activeSummary = buildList {
                        if (currentSecretKeyState.text.isNotEmpty()) add("Current Secret Key")
                        if (currentKeyFileBytes != null) add("Current Key File (${currentKeyFileName ?: "selected"})")
                        if (newSecretKeyState.text.isNotEmpty()) add("New Secret Key")
                        if (newKeyFileBytes != null) add("New Key File (${newKeyFileName ?: "selected"})")
                    }.joinToString(" \u2022 ")
                    Surface(
                        color = MaterialTheme.colorScheme.secondaryContainer,
                        contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                        ) {
                            Text(
                                text = "Active: $activeSummary",
                                style = MaterialTheme.typography.labelMedium,
                                modifier = Modifier.weight(1f)
                            )
                            TextButton(
                                onClick = {
                                    currentSecretKeyState.wipeAndClear()
                                    currentKeyFileBytes?.close()
                                    currentKeyFileBytes = null
                                    currentKeyFileName = null
                                    newSecretKeyState.wipeAndClear()
                                    generatedNewSecretKeyPreview?.close()
                                    generatedNewSecretKeyPreview = null
                                    kitExportStatus = null
                                    newKeyFileBytes?.close()
                                    newKeyFileBytes = null
                                    newKeyFileName = null
                                    if (generatedNewPasswordPreview == null) {
                                        confirmedRecordedOffline = false
                                    }
                                },
                                enabled = !isUpdating
                            ) {
                                Text("Clear")
                            }
                        }
                    }
                }

                if (showAdvancedFactors) {
                    SecretPasswordField(
                        state = currentSecretKeyState,
                        label = "Current Secret Key (if enabled)",
                        enabled = !isUpdating,
                        wipeOnDispose = false
                    )
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        OutlinedButton(
                            onClick = {
                                scope.launch {
                                    when (val res = container.sessionManager.pickKeyFileViaSaf()) {
                                        is KeyFileImportResult.Success -> {
                                            currentKeyFileBytes?.close()
                                            currentKeyFileBytes = res.keyFileBytes
                                            currentKeyFileName = res.displayName
                                        }
                                        is KeyFileImportResult.Error -> errorMessage = res.message
                                        is KeyFileImportResult.FileTooLarge -> errorMessage = "Key file too large."
                                        KeyFileImportResult.Cancelled -> Unit
                                    }
                                }
                            },
                            enabled = !isUpdating,
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(currentKeyFileName ?: "Select Current Key File (Optional)")
                        }
                        if (currentKeyFileBytes != null) {
                            TextButton(
                                onClick = {
                                    currentKeyFileBytes?.close()
                                    currentKeyFileBytes = null
                                    currentKeyFileName = null
                                },
                                enabled = !isUpdating
                            ) {
                                Text("Clear")
                            }
                        }
                    }

                    HorizontalDivider()

                    SecretPasswordField(
                        state = newSecretKeyState,
                        label = "New Secret Key (Optional, DB1-...)",
                        enabled = !isUpdating,
                        wipeOnDispose = false
                    )
                    OutlinedButton(
                        onClick = {
                            SecretKey128.generate().use { raw ->
                                val formatted = SecretKey128.format(raw)
                                generatedNewSecretKeyPreview?.close()
                                generatedNewSecretKeyPreview = formatted
                                formatted.useChars { chars ->
                                    newSecretKeyState.replaceFromCharArray(chars)
                                }
                                confirmedRecordedOffline = false
                                kitExportStatus = null
                            }
                        },
                        enabled = !isUpdating,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Generate Fresh 128-bit Secret Key")
                    }
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        OutlinedButton(
                            onClick = {
                                scope.launch {
                                    when (val res = container.sessionManager.pickKeyFileViaSaf()) {
                                        is KeyFileImportResult.Success -> {
                                            newKeyFileBytes?.close()
                                            newKeyFileBytes = res.keyFileBytes
                                            newKeyFileName = res.displayName
                                        }
                                        is KeyFileImportResult.Error -> errorMessage = res.message
                                        is KeyFileImportResult.FileTooLarge -> errorMessage = "Key file too large."
                                        KeyFileImportResult.Cancelled -> Unit
                                    }
                                }
                            },
                            enabled = !isUpdating,
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(newKeyFileName ?: "Select New Key File (Optional)")
                        }
                        if (newKeyFileBytes != null) {
                            TextButton(
                                onClick = {
                                    newKeyFileBytes?.close()
                                    newKeyFileBytes = null
                                    newKeyFileName = null
                                },
                                enabled = !isUpdating
                            ) {
                                Text("Clear")
                            }
                        }
                    }
                }

                val secretKeyPreview = generatedNewSecretKeyPreview
                if (secretKeyPreview != null && !secretKeyPreview.isDestroyed) {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceVariant,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.padding(12.dp)
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    text = "Generated 128-bit Secret Key (Required on Future Unlocks)",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.weight(1f)
                                )
                                IconButton(
                                    onClick = {
                                        container.secureClipboard.copySecret(
                                            label = "New 128-bit Secret Key",
                                            secret = secretKeyPreview
                                        )
                                    },
                                    enabled = !isUpdating
                                ) {
                                    Icon(
                                        imageVector = DeadboltIcons.ContentCopy,
                                        contentDescription = "Copy generated secret key"
                                    )
                                }
                            }
                            ColorCodedSecretText(
                                secret = secretKeyPreview,
                                revealed = true,
                                separator = '-',
                                style = DeadboltTypography.secretMonospace
                            )
                            OutlinedButton(
                                onClick = {
                                    if (isExportingKit || isUpdating) return@OutlinedButton
                                    isExportingKit = true
                                    kitExportStatus = null
                                    scope.launch {
                                        var copyForPdf: SecretChars? = null
                                        try {
                                            copyForPdf = SecretChars.adopt(secretKeyPreview.copyChars())
                                            val res = container.sessionManager.exportEmergencyKitPdf(
                                                secretKeyToInclude = copyForPdf
                                            )
                                            copyForPdf = null
                                            kitExportStatus = when (res) {
                                                is DocumentExportResult.Success ->
                                                    "Emergency Kit saved: ${res.displayName}"
                                                DocumentExportResult.Cancelled ->
                                                    "Emergency Kit export cancelled."
                                                is DocumentExportResult.Error ->
                                                    res.message
                                            }
                                        } finally {
                                            copyForPdf?.close()
                                            isExportingKit = false
                                        }
                                    }
                                },
                                enabled = !isExportingKit && !isUpdating,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Icon(
                                    imageVector = DeadboltIcons.Download,
                                    contentDescription = null,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(Modifier.width(8.dp))
                                Text(if (isExportingKit) "Exporting PDF..." else "Export Emergency Kit PDF")
                            }
                            if (kitExportStatus != null) {
                                Text(
                                    text = kitExportStatus.orEmpty(),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }

                if (requiresOfflineConfirmation) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable(enabled = !isUpdating) {
                                confirmedRecordedOffline = !confirmedRecordedOffline
                            }
                    ) {
                        Checkbox(
                            checked = confirmedRecordedOffline,
                            onCheckedChange = { confirmedRecordedOffline = it },
                            enabled = !isUpdating
                        )
                        Text(
                            text = "I have recorded these credentials offline",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }

                if (biometricReady) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = "Re-wrap Biometric Unlock with new key",
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.weight(1f)
                        )
                        Switch(
                            checked = rewrapBiometrics,
                            onCheckedChange = { rewrapBiometrics = it },
                            enabled = !isUpdating
                        )
                    }
                }

                if (errorMessage != null) {
                    Surface(
                        color = MaterialTheme.colorScheme.errorContainer,
                        contentColor = MaterialTheme.colorScheme.onErrorContainer,
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = errorMessage.orEmpty(),
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(10.dp)
                        )
                    }
                }

                Row(
                    horizontalArrangement = Arrangement.End,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    TextButton(
                        onClick = onDismiss,
                        enabled = !isUpdating && !isExportingKit
                    ) {
                        Text("Cancel")
                    }
                    Spacer(Modifier.width(8.dp))
                    Button(
                        onClick = ::submitChange,
                        enabled = !isUpdating && !isExportingKit &&
                            (!requiresOfflineConfirmation || confirmedRecordedOffline)
                    ) {
                        if (isUpdating) {
                            CircularProgressIndicator(strokeWidth = 2.dp, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(8.dp))
                        }
                        Text(if (isUpdating) "Re-Encrypting..." else "Update Credentials")
                    }
                }
            }
        }
    }
}
