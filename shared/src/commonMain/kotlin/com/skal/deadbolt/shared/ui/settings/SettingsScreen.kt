// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Deadbolt — Strictly offline, zero-network KDBX password manager.
 * Copyright (C) 2026 Sivasubramanian Kubendiran (SKAL Studios)
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package com.skal.deadbolt.shared.ui.settings

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.skal.deadbolt.core.crypto.envelope.SecretKey128
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.primitives.Argon2Variant
import com.skal.deadbolt.core.platform.biometrics.BiometricAvailability
import com.skal.deadbolt.core.platform.biometrics.BiometricResult
import com.skal.deadbolt.core.platform.storage.DocumentExportResult
import com.skal.deadbolt.core.vault.kdbx.KdbxCipher
import com.skal.deadbolt.shared.autofill.AutofillPlatform
import com.skal.deadbolt.shared.autofill.openAutofillServiceSettings
import com.skal.deadbolt.shared.autofill.queryAutofillServiceStatus
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import com.skal.deadbolt.shared.session.VaultSessionManager
import com.skal.deadbolt.shared.session.VaultSessionState
import com.skal.deadbolt.shared.ui.components.DeadboltTextField
import com.skal.deadbolt.shared.ui.components.DisplayFormatting
import com.skal.deadbolt.shared.ui.components.SecretPasswordField
import com.skal.deadbolt.shared.ui.components.SecureModalBottomSheet
import com.skal.deadbolt.shared.ui.components.ZeroNetworkBadge
import com.skal.deadbolt.shared.ui.components.extractSecretChars
import com.skal.deadbolt.shared.ui.components.wipeAndClear
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
import com.skal.deadbolt.shared.ui.theme.DeadboltThemeTokens
import com.skal.deadbolt.shared.ui.theme.deadboltPrimaryButtonColors
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    container: DeadboltAppContainer,
    unlockedState: VaultSessionState.Unlocked,
    onOpenChangeMasterPassword: () -> Unit,
    onOpenVaultHealth: () -> Unit,
    onShowMessage: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val scope = rememberCoroutineScope()
    val lifecycleOwner = LocalLifecycleOwner.current
    val biometricAvailability = remember(unlockedState.hardwareTier) {
        container.sessionManager.checkBiometricAvailability()
    }
    var autofillStatus by remember { mutableStateOf(queryAutofillServiceStatus()) }
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                autofillStatus = queryAutofillServiceStatus()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
    var isExportingBackup by remember { mutableStateOf(false) }
    var isImportingBackup by remember { mutableStateOf(false) }
    var isImportingCsv by remember { mutableStateOf(false) }
    var isGeneratingKeyFile by remember { mutableStateOf(false) }
    var isTogglingBiometric by remember { mutableStateOf(false) }
    var isSyncingQuickType by remember { mutableStateOf(false) }
    var showEmergencyKitSheet by remember { mutableStateOf(false) }
    var showEncryptionSettingsSheet by remember { mutableStateOf(false) }
    var showAboutSecuritySheet by remember { mutableStateOf(false) }

    val snapshot = unlockedState.vaultSnapshot
    val backup = unlockedState.backupState
    val autoLock = unlockedState.autoLockConfig
    val secColors = DeadboltThemeTokens.securityColors

    Column(
        verticalArrangement = Arrangement.spacedBy(18.dp),
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 14.dp)
    ) {
        // 1. BACKUP & RECOVERY
        SettingsSection(title = "BACKUP & RECOVERY") {
            SettingsActionRow(
                icon = DeadboltIcons.Backup,
                iconTint = if (backup.changesSinceLastExport > 0) {
                    secColors.warningAccent
                } else {
                    MaterialTheme.colorScheme.primary
                },
                title = "Export Encrypted Backup",
                subtitle = DisplayFormatting.formatBackupStatusSubtitle(
                    changesSinceLastExport = backup.changesSinceLastExport,
                    lastExportEpochSeconds = backup.lastExportEpochSeconds
                ),
                subtitleColor = if (backup.changesSinceLastExport > 0) {
                    secColors.warningAccent
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                },
                isBusy = isExportingBackup,
                onClick = {
                    if (isExportingBackup) return@SettingsActionRow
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
                }
            )

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            SettingsActionRow(
                icon = DeadboltIcons.Merge,
                title = "Import & Merge Backup",
                subtitle = "Compare and merge another .kdbx file",
                isBusy = isImportingBackup,
                onClick = {
                    if (isImportingBackup) return@SettingsActionRow
                    isImportingBackup = true
                    scope.launch {
                        val res = container.sessionManager.pickBackupForImportViaSaf()
                        isImportingBackup = false
                        res.onFailure { err ->
                            onShowMessage(err.message ?: "Import cancelled.")
                        }
                    }
                }
            )

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            SettingsActionRow(
                icon = DeadboltIcons.UploadFile,
                title = "Import from CSV (Offline)",
                subtitle = "Migrate from KeePassXC, Bitwarden, 1Password, or browsers",
                isBusy = isImportingCsv,
                onClick = {
                    if (isImportingCsv) return@SettingsActionRow
                    isImportingCsv = true
                    scope.launch {
                        val res = container.sessionManager.pickCsvForImportViaSaf()
                        isImportingCsv = false
                        res.onFailure { err ->
                            onShowMessage(err.message ?: "CSV import cancelled.")
                        }
                    }
                }
            )

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            SettingsActionRow(
                icon = DeadboltIcons.Description,
                title = "Export Emergency Kit PDF",
                subtitle = "Printable offline recovery sheet",
                onClick = { showEmergencyKitSheet = true }
            )
        }

        // 2. SECURITY & AUTO-LOCK
        SettingsSection(title = "SECURITY & AUTO-LOCK") {
            // Biometric Unlock Toggle
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 14.dp)
            ) {
                Icon(
                    imageVector = DeadboltIcons.Biometric,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp)
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Biometric Unlock",
                        style = MaterialTheme.typography.bodyLarge
                    )
                    Text(
                        text = when {
                            unlockedState.hardwareTier != null ->
                                "Active (${DisplayFormatting.formatHardwareTierLabel(unlockedState.hardwareTier)})"
                            biometricAvailability == BiometricAvailability.READY ->
                                "Fast hardware-backed unlock"
                            else -> when (biometricAvailability) {
                                BiometricAvailability.NONE_ENROLLED ->
                                    "Set up fingerprint or face unlock in device settings"
                                BiometricAvailability.HARDWARE_UNAVAILABLE ->
                                    "Biometric sensor temporarily unavailable"
                                BiometricAvailability.NO_HARDWARE ->
                                    "No biometric sensor on this device"
                                BiometricAvailability.SECURITY_UPDATE_REQUIRED ->
                                    "Device security update required"
                                BiometricAvailability.UNSUPPORTED, BiometricAvailability.READY ->
                                    "Biometric unlock unsupported on this device"
                            }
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
                                        onShowMessage(
                                            "Biometric unlock enabled (${DisplayFormatting.formatHardwareTierLabel(res.value)})."
                                        )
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

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            // Auto-Lock Timeout Segmented Row
            Column(
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 14.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Icon(
                        imageVector = DeadboltIcons.Timer,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(20.dp)
                    )
                    Text(
                        text = "Auto-Lock Timeout",
                        style = MaterialTheme.typography.bodyLarge
                    )
                }

                val timeoutOptions = listOf(
                    30 to "30s",
                    60 to "1m",
                    120 to "2m",
                    300 to "5m",
                    600 to "10m"
                )
                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    timeoutOptions.forEachIndexed { idx, (seconds, label) ->
                        SegmentedButton(
                            selected = autoLock.idleTimeoutSeconds == seconds,
                            onClick = {
                                scope.launch {
                                    container.sessionManager.updateAutoLockConfig(
                                        autoLock.copy(idleTimeoutSeconds = seconds)
                                    )
                                }
                            },
                            shape = SegmentedButtonDefaults.itemShape(
                                index = idx,
                                count = timeoutOptions.size
                            ),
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
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            SettingsSwitchRow(
                title = "Lock on App Background",
                subtitle = "Clear decrypted RAM immediately when switching apps",
                checked = autoLock.lockOnBackground,
                onCheckedChange = { checked ->
                    scope.launch {
                        container.sessionManager.updateAutoLockConfig(
                            autoLock.copy(lockOnBackground = checked)
                        )
                    }
                }
            )

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            SettingsSwitchRow(
                title = "Lock on Screen Off",
                subtitle = "Lock immediately when the display turns off",
                checked = autoLock.lockOnScreenOff,
                onCheckedChange = { checked ->
                    scope.launch {
                        container.sessionManager.updateAutoLockConfig(
                            autoLock.copy(lockOnScreenOff = checked)
                        )
                    }
                }
            )

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            SettingsActionRow(
                icon = DeadboltIcons.Key,
                title = "Change Master Password",
                subtitle = "Update password, secret key, or key file",
                onClick = onOpenChangeMasterPassword
            )

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            SettingsActionRow(
                icon = DeadboltIcons.HealthCheck,
                title = "Vault Health Audit",
                subtitle = "Check weak, reused, stale, or 2FA-missing entries",
                onClick = onOpenVaultHealth
            )

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            val writeOpts = unlockedState.writeOptions
            val cipherShort = when (writeOpts.cipher) {
                KdbxCipher.CHACHA20 -> "ChaCha20"
                KdbxCipher.AES_256_CBC -> "AES-256-CBC"
            }
            SettingsActionRow(
                icon = DeadboltIcons.Tune,
                title = "Encryption & KDF Settings",
                subtitle = "$cipherShort \u2022 Argon2 ${writeOpts.kdfParams.memoryKiB / 1024} MiB",
                onClick = { showEncryptionSettingsSheet = true }
            )

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            SettingsActionRow(
                icon = DeadboltIcons.Key,
                title = "Generate Key File (.keyx)",
                subtitle = "Create a local KeePass 2.0 XML key file",
                isBusy = isGeneratingKeyFile,
                onClick = {
                    if (isGeneratingKeyFile) return@SettingsActionRow
                    isGeneratingKeyFile = true
                    scope.launch {
                        val res = container.sessionManager.generateAndExportKeyFileViaSaf()
                        isGeneratingKeyFile = false
                        when (res) {
                            is DocumentExportResult.Success ->
                                onShowMessage("Generated key file: ${res.displayName}")
                            DocumentExportResult.Cancelled ->
                                onShowMessage("Key file export cancelled.")
                            is DocumentExportResult.Error ->
                                onShowMessage(res.message)
                        }
                    }
                }
            )

            if (autofillStatus.supported) {
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                when (autofillStatus.platform) {
                    AutofillPlatform.ANDROID -> {
                        SettingsActionRow(
                            icon = DeadboltIcons.Shield,
                            iconTint = if (autofillStatus.enabled) {
                                secColors.onVerifiedContainer
                            } else {
                                secColors.warningAccent
                            },
                            title = "Android Autofill Service",
                            subtitle = if (autofillStatus.enabled) {
                                "Enabled as system autofill provider (Tap to manage)"
                            } else {
                                "Disabled \u2022 Tap to enable in Android System Settings"
                            },
                            subtitleColor = if (autofillStatus.enabled) {
                                secColors.onVerifiedContainer
                            } else {
                                secColors.warningAccent
                            },
                            onClick = {
                                scope.launch {
                                    val opened = openAutofillServiceSettings(container.autoLockController)
                                    autofillStatus = queryAutofillServiceStatus()
                                    if (!opened) {
                                        onShowMessage("Unable to open system Autofill settings.")
                                    }
                                }
                            }
                        )
                    }

                    AutofillPlatform.IOS -> {
                        SettingsActionRow(
                            icon = DeadboltIcons.Shield,
                            iconTint = if (autofillStatus.enabled) {
                                secColors.onVerifiedContainer
                            } else {
                                secColors.warningAccent
                            },
                            title = "iOS AutoFill & Passwords",
                            subtitle = if (autofillStatus.enabled) {
                                "Enabled in iOS AutoFill Passwords (Tap to manage)"
                            } else {
                                "Enable in iOS Settings \u203A General \u203A AutoFill & Passwords"
                            },
                            subtitleColor = if (autofillStatus.enabled) {
                                secColors.onVerifiedContainer
                            } else {
                                secColors.warningAccent
                            },
                            onClick = {
                                scope.launch {
                                    val opened = openAutofillServiceSettings(container.autoLockController)
                                    autofillStatus = queryAutofillServiceStatus()
                                    if (!opened) {
                                        onShowMessage(
                                            "Open iOS Settings \u203A General \u203A AutoFill & Passwords and enable Deadbolt."
                                        )
                                    }
                                }
                            }
                        )

                        if (autofillStatus.supportsQuickTypeSync) {
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                            SettingsActionRow(
                                icon = DeadboltIcons.Refresh,
                                title = "Sync QuickType Suggestions",
                                subtitle = "Updates domain & username suggestions only (never passwords)",
                                isBusy = isSyncingQuickType,
                                onClick = {
                                    if (isSyncingQuickType) return@SettingsActionRow
                                    isSyncingQuickType = true
                                    scope.launch {
                                        val res = container.sessionManager.syncQuickTypeIndex()
                                        isSyncingQuickType = false
                                        autofillStatus = queryAutofillServiceStatus()
                                        res.fold(
                                            onSuccess = { count ->
                                                onShowMessage("Synced $count domain/username QuickType suggestions.")
                                            },
                                            onFailure = { err ->
                                                onShowMessage(err.message ?: "QuickType sync unavailable.")
                                            }
                                        )
                                    }
                                }
                            )

                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                            SettingsActionRow(
                                icon = DeadboltIcons.Delete,
                                title = "Clear QuickType Index",
                                subtitle = "Remove all Deadbolt domain/username suggestions from iOS",
                                onClick = {
                                    scope.launch {
                                        val res = container.sessionManager.clearQuickTypeIndex()
                                        if (res.getOrDefault(false)) {
                                            onShowMessage("Cleared QuickType credential suggestions.")
                                        } else {
                                            onShowMessage("Unable to clear QuickType credential index.")
                                        }
                                    }
                                }
                            )
                        }
                    }
                }
            }
        }

        // 3. VAULT & PRIVACY
        SettingsSection(title = "VAULT & PRIVACY") {
            SettingsActionRow(
                icon = DeadboltIcons.Shield,
                title = "About & Security Verification",
                subtitle = "KDBX 4.1 \u2022 ${DisplayFormatting.formatEntries(snapshot.entryCount)} \u2022 GPL-3.0 \u2022 100% offline",
                onClick = { showAboutSecuritySheet = true }
            )
        }

        Spacer(Modifier.height(84.dp))
    }

    if (showEmergencyKitSheet) {
        EmergencyKitBottomSheet(
            container = container,
            onDismiss = { showEmergencyKitSheet = false },
            onShowMessage = onShowMessage
        )
    }

    if (showEncryptionSettingsSheet) {
        EncryptionSettingsSheet(
            container = container,
            unlockedState = unlockedState,
            onDismiss = { showEncryptionSettingsSheet = false },
            onShowMessage = onShowMessage
        )
    }

    if (showAboutSecuritySheet) {
        AboutSecurityBottomSheet(
            unlockedState = unlockedState,
            onDismiss = { showAboutSecuritySheet = false }
        )
    }
}

@Composable
private fun SettingsSection(
    title: String,
    content: @Composable () -> Unit
) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            text = title,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier
                .padding(horizontal = 4.dp)
                .semantics { heading() }
        )
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = MaterialTheme.colorScheme.surfaceContainerLow,
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                content()
            }
        }
    }
}

@Composable
private fun SettingsActionRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    onClick: () -> Unit,
    iconTint: Color = MaterialTheme.colorScheme.primary,
    subtitleColor: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    isBusy: Boolean = false
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(enabled = !isBusy, onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 14.dp)
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = iconTint,
            modifier = Modifier.size(20.dp)
        )
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyLarge,
                color = MaterialTheme.colorScheme.onSurface
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = subtitleColor
            )
        }
        if (isBusy) {
            CircularProgressIndicator(strokeWidth = 2.dp, modifier = Modifier.size(18.dp))
        } else {
            Icon(
                imageVector = DeadboltIcons.ChevronRight,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(18.dp)
            )
        }
    }
}

@Composable
private fun SettingsSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 12.dp)
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(text = title, style = MaterialTheme.typography.bodyLarge)
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}

@Composable
private fun EmergencyKitBottomSheet(
    container: DeadboltAppContainer,
    onDismiss: () -> Unit,
    onShowMessage: (String) -> Unit
) {
    val scope = rememberCoroutineScope()
    var includeSecretKey by remember { mutableStateOf(false) }
    val secretKeyState = remember { TextFieldState() }
    var backupLocationHint by remember {
        mutableStateOf(VaultSessionManager.DEFAULT_BACKUP_LOCATION_HINT)
    }
    var isExporting by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }

    DisposableEffect(Unit) {
        onDispose { secretKeyState.wipeAndClear() }
    }

    SecureModalBottomSheet(
        onDismissRequest = { if (!isExporting) onDismiss() },
        dismissOnBackPress = !isExporting
    ) {
        Column(
            verticalArrangement = Arrangement.spacedBy(12.dp),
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
                    text = "Emergency Kit PDF",
                    style = MaterialTheme.typography.titleLarge
                )
                IconButton(onClick = onDismiss, enabled = !isExporting) {
                    Icon(DeadboltIcons.Close, contentDescription = "Close")
                }
            }

            Text(
                text = "Creates a printable recovery sheet with vault metadata, KDF parameters, and space to hand-write your Master Password. Your password is never printed on the PDF.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Include 128-bit Secret Key", style = MaterialTheme.typography.bodyMedium)
                    Text(
                        text = "Print your DB1-... recovery key on the sheet",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Switch(
                    checked = includeSecretKey,
                    enabled = !isExporting,
                    onCheckedChange = { checked ->
                        includeSecretKey = checked
                        if (!checked) {
                            secretKeyState.wipeAndClear()
                            errorMessage = null
                        }
                    }
                )
            }

            AnimatedVisibility(visible = includeSecretKey) {
                SecretPasswordField(
                    state = secretKeyState,
                    label = "128-bit Secret Key",
                    placeholder = "DB1-...",
                    enabled = !isExporting,
                    wipeOnDispose = false
                )
            }

            DeadboltTextField(
                value = backupLocationHint,
                onValueChange = { backupLocationHint = it },
                label = "Backup Location Hint",
                placeholder = VaultSessionManager.DEFAULT_BACKUP_LOCATION_HINT,
                enabled = !isExporting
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
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth()
            ) {
                TextButton(onClick = onDismiss, enabled = !isExporting) {
                    Text("Cancel")
                }
                Spacer(Modifier.width(8.dp))
                Button(
                    onClick = {
                        if (isExporting) return@Button
                        errorMessage = null
                        if (includeSecretKey && secretKeyState.text.isEmpty()) {
                            errorMessage = "Enter your 128-bit Secret Key or turn off the toggle."
                            return@Button
                        }
                        isExporting = true
                        scope.launch {
                            var formattedKeyToInclude: SecretChars? = null
                            try {
                                if (includeSecretKey && secretKeyState.text.isNotEmpty()) {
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
                    enabled = !isExporting,
                    colors = deadboltPrimaryButtonColors(),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Text(if (isExporting) "Saving..." else "Save PDF")
                }
            }

            Spacer(Modifier.height(8.dp))
        }
    }
}

@Composable
private fun AboutSecurityBottomSheet(
    unlockedState: VaultSessionState.Unlocked,
    onDismiss: () -> Unit
) {
    val snapshot = unlockedState.vaultSnapshot
    val kdf = unlockedState.writeOptions.kdfParams
    val variantLabel = when (kdf.variant) {
        Argon2Variant.ARGON2_ID -> "Argon2id"
        Argon2Variant.ARGON2_D -> "Argon2d"
    }
    val cipherLabel = when (unlockedState.writeOptions.cipher) {
        KdbxCipher.CHACHA20 -> "ChaCha20 (20-round) + HMAC-SHA256"
        KdbxCipher.AES_256_CBC -> "AES-256-CBC + HMAC-SHA256"
    }

    SecureModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            verticalArrangement = Arrangement.spacedBy(12.dp),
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
                    text = "About & Security Verification",
                    style = MaterialTheme.typography.titleLarge
                )
                IconButton(onClick = onDismiss) {
                    Icon(DeadboltIcons.Close, contentDescription = "Close")
                }
            }

            ZeroNetworkBadge(hardwareTier = unlockedState.hardwareTier)

            Surface(
                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.padding(14.dp)
                ) {
                    Text(
                        text = snapshot.databaseName,
                        style = MaterialTheme.typography.titleSmall
                    )
                    Text(
                        text = "${DisplayFormatting.formatEntries(snapshot.entryCount)} \u2022 " +
                            "${DisplayFormatting.formatItems(snapshot.recycleBinCount)} in Trash",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Text(
                        text = "Format: KDBX 4.1 (KeePassXC & KeePassDX compatible)",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Text(
                        text = "Key Derivation: $variantLabel (${kdf.memoryKiB / 1024} MiB, " +
                            "${kdf.iterations} iterations, ${DisplayFormatting.formatLanes(kdf.parallelism)})",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Text(
                        text = "Cipher: $cipherLabel",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Text(
                        text = "Hardware Security: ${DisplayFormatting.formatHardwareTierLabel(unlockedState.hardwareTier)}",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }

            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    text = "Security Architecture",
                    style = MaterialTheme.typography.titleSmall
                )
                Text(
                    text = "\u2022 Zero Network Permissions: Deadbolt declares no INTERNET permission and transmits zero telemetry.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = "\u2022 Open Standard Format: Standard KDBX 4.1 keeps your encrypted vault portable across devices.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = "\u2022 Hardened Device Isolation: FLAG_SECURE blocks screenshots and task previews; OS cloud backup is disabled; writes are atomic.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Surface(
                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                    modifier = Modifier.padding(14.dp)
                ) {
                    Text(
                        text = "License & Copyright",
                        style = MaterialTheme.typography.titleSmall
                    )
                    Text(
                        text = "Deadbolt \u2022 Copyright (C) 2026 Sivasubramanian Kubendiran (SKAL Studios)",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Text(
                        text = "Licensed under the GNU General Public License v3.0 (GPL-3.0-or-later). " +
                            "This program comes with ABSOLUTELY NO WARRANTY.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            Button(
                onClick = onDismiss,
                colors = deadboltPrimaryButtonColors(),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Done")
            }

            Spacer(Modifier.height(8.dp))
        }
    }
}
