package com.skal.deadbolt.shared.ui.backup

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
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
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import com.skal.deadbolt.core.crypto.envelope.SecretKey128
import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.platform.storage.DocumentExportResult
import com.skal.deadbolt.core.platform.storage.KeyFileImportResult
import com.skal.deadbolt.core.vault.merge.ConflictResolution
import com.skal.deadbolt.core.vault.merge.EntryConflict
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import com.skal.deadbolt.shared.session.DiffEntryItem
import com.skal.deadbolt.shared.session.ImportPreviewResult
import com.skal.deadbolt.shared.session.MergeSummary
import com.skal.deadbolt.shared.session.PendingImportUiState
import com.skal.deadbolt.shared.session.VaultDiffSummary
import com.skal.deadbolt.shared.session.VaultSessionState
import com.skal.deadbolt.shared.ui.components.SecretPasswordField
import com.skal.deadbolt.shared.ui.components.SecureDialog
import com.skal.deadbolt.shared.ui.components.TimestampFormatter
import com.skal.deadbolt.shared.ui.components.extractSecretChars
import com.skal.deadbolt.shared.ui.components.wipeAndClear
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
import com.skal.deadbolt.shared.ui.theme.DeadboltThemeTokens
import kotlinx.coroutines.launch

/**
 * Quick Backup & Sync Action sheet launched from the top-bar Backup Status Pill or reminder banner.
 */
@Composable
fun BackupActionDialog(
    container: DeadboltAppContainer,
    unlockedState: VaultSessionState.Unlocked,
    onDismiss: () -> Unit,
    onShowMessage: (String) -> Unit
) {
    val scope = rememberCoroutineScope()
    var isBusy by remember { mutableStateOf(false) }
    val backup = unlockedState.backupState

    SecureDialog(onDismissRequest = { if (!isBusy) onDismiss() }) {
        Surface(
            shape = RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 6.dp,
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier.padding(20.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "Encrypted Backup & Merge",
                        style = MaterialTheme.typography.titleLarge
                    )
                    IconButton(onClick = onDismiss, enabled = !isBusy) {
                        Icon(DeadboltIcons.Close, contentDescription = "Close")
                    }
                }

                Text(
                    text = if (backup.changesSinceLastExport > 0) {
                        "${backup.changesSinceLastExport} change(s) have not yet been exported to an external .kdbx backup."
                    } else {
                        "Your local vault matches your latest exported encrypted backup."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                val lastFileName = backup.lastExportFileName
                val lastExportEpoch = backup.lastExportEpochSeconds
                if (lastFileName != null && lastExportEpoch != null) {
                    Text(
                        text = "Last export: $lastFileName (${TimestampFormatter.formatDateTimeUtc(lastExportEpoch)})",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                Button(
                    onClick = {
                        if (isBusy) return@Button
                        isBusy = true
                        scope.launch {
                            val res = container.sessionManager.exportBackupViaSaf()
                            isBusy = false
                            when (res) {
                                is DocumentExportResult.Success -> {
                                    onShowMessage("Exported encrypted backup: ${res.displayName}")
                                    onDismiss()
                                }
                                DocumentExportResult.Cancelled -> onShowMessage("Backup export cancelled.")
                                is DocumentExportResult.Error -> onShowMessage(res.message)
                            }
                        }
                    },
                    enabled = !isBusy,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(DeadboltIcons.Backup, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Export Encrypted Backup (.kdbx)")
                }

                OutlinedButton(
                    onClick = {
                        if (isBusy) return@OutlinedButton
                        isBusy = true
                        scope.launch {
                            val res = container.sessionManager.pickBackupForImportViaSaf()
                            isBusy = false
                            res.onSuccess {
                                onDismiss()
                            }.onFailure { err ->
                                onShowMessage(err.message ?: "Import cancelled.")
                            }
                        }
                    },
                    enabled = !isBusy,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(DeadboltIcons.Merge, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Import & Merge Backup (.kdbx)")
                }
            }
        }
    }
}

/**
 * Host composable that automatically renders the two-step SAF Import & Merge workflow
 * (`RemoteBackupUnlockDialog` -> `VaultDiffMergeDialog`) whenever `unlockedState.pendingImport != null`.
 */
@Composable
fun PendingImportMergeHost(
    container: DeadboltAppContainer,
    pendingImport: PendingImportUiState?,
    onShowMessage: (String) -> Unit
) {
    val scope = rememberCoroutineScope()

    when (pendingImport) {
        null -> Unit
        is PendingImportUiState.AwaitingCredentials -> {
            RemoteBackupUnlockDialog(
                container = container,
                state = pendingImport,
                onCancel = {
                    scope.launch { container.sessionManager.cancelPendingImport() }
                }
            )
        }
        is PendingImportUiState.ReadyToMerge -> {
            VaultDiffMergeDialog(
                container = container,
                state = pendingImport,
                onCancel = {
                    scope.launch { container.sessionManager.cancelPendingImport() }
                },
                onMerged = { summary ->
                    onShowMessage(formatMergeSummaryMessage(summary))
                },
                onShowMessage = onShowMessage
            )
        }
    }
}

@Composable
private fun RemoteBackupUnlockDialog(
    container: DeadboltAppContainer,
    state: PendingImportUiState.AwaitingCredentials,
    onCancel: () -> Unit
) {
    val scope = rememberCoroutineScope()
    val passwordState = remember(state.displayName) { TextFieldState() }
    val secretKeyState = remember(state.displayName) { TextFieldState() }
    var showAdvancedFactors by remember { mutableStateOf(false) }
    var keyFileBytes by remember { mutableStateOf<SecretBytes?>(null) }
    var keyFileName by remember { mutableStateOf<String?>(null) }
    var isDecrypting by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }

    // CRITICAL MEMORY HYGIENE: Zero all credentials and key file bytes on dismiss.
    DisposableEffect(Unit) {
        onDispose {
            passwordState.wipeAndClear()
            secretKeyState.wipeAndClear()
            keyFileBytes?.close()
            keyFileBytes = null
        }
    }

    fun submitDecrypt() {
        if (isDecrypting) return
        errorMessage = null
        isDecrypting = true

        scope.launch {
            var passwordSecret = if (passwordState.text.isNotEmpty()) {
                passwordState.extractSecretChars(clearAfter = false)
            } else {
                null
            }
            var parsedSecretKey: SecretBytes? = null
            var keyFileCopy: SecretBytes? = null
            try {
                if (secretKeyState.text.isNotEmpty()) {
                    val rawChars = secretKeyState.extractSecretChars(clearAfter = false)
                    try {
                        parsedSecretKey = SecretKey128.parse(rawChars)
                    } catch (e: IllegalArgumentException) {
                        errorMessage = e.message ?: "Invalid Secret Key format."
                        return@launch
                    } finally {
                        rawChars.close()
                    }
                }
                keyFileCopy = keyFileBytes?.let { SecretBytes.adopt(it.copyBytes()) }

                val result = container.sessionManager.previewPendingBackupCredentials(
                    masterPassword = passwordSecret,
                    secretKey128 = parsedSecretKey,
                    keyFileBytes = keyFileCopy
                )
                // Ownership transferred to previewPendingBackupCredentials, which closes them in finally.
                passwordSecret = null
                parsedSecretKey = null
                keyFileCopy = null

                when (result) {
                    is ImportPreviewResult.Ready -> {
                        passwordState.wipeAndClear()
                        secretKeyState.wipeAndClear()
                    }
                    ImportPreviewResult.WrongCredentials -> {
                        errorMessage = "Incorrect credentials for this backup file. Try again."
                    }
                    is ImportPreviewResult.CorruptedVault -> {
                        errorMessage = result.message
                    }
                    ImportPreviewResult.VaultLocked -> {
                        errorMessage = "Vault locked."
                    }
                    is ImportPreviewResult.UnexpectedError -> {
                        errorMessage = result.message
                    }
                }
            } finally {
                passwordSecret?.close()
                parsedSecretKey?.close()
                keyFileCopy?.close()
                isDecrypting = false
            }
        }
    }

    SecureDialog(
        onDismissRequest = { if (!isDecrypting) onCancel() },
        dismissOnBackPress = !isDecrypting,
        dismissOnClickOutside = !isDecrypting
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
                    text = "Unlock Backup to Compare",
                    style = MaterialTheme.typography.titleLarge
                )
                Text(
                    text = "File: ${state.displayName} (${state.sizeBytes / 1024} KiB). Enter the credentials protecting this backup to preview entry-level differences before merging.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                SecretPasswordField(
                    state = passwordState,
                    label = "Backup Master Password",
                    enabled = !isDecrypting,
                    imeAction = ImeAction.Done,
                    onKeyboardSubmit = ::submitDecrypt,
                    wipeOnDispose = false
                )

                TextButton(
                    onClick = { showAdvancedFactors = !showAdvancedFactors },
                    enabled = !isDecrypting
                ) {
                    Text(if (showAdvancedFactors) "Hide Secret Key / Key File" else "Use Secret Key or Key File")
                }

                val hasHiddenFactors = !showAdvancedFactors &&
                    (secretKeyState.text.isNotEmpty() || keyFileBytes != null)
                if (hasHiddenFactors) {
                    val activeSummary = buildList {
                        if (secretKeyState.text.isNotEmpty()) add("128-bit Secret Key")
                        if (keyFileBytes != null) add("Key File (${keyFileName ?: "selected"})")
                    }.joinToString(" + ")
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
                                    secretKeyState.wipeAndClear()
                                    keyFileBytes?.close()
                                    keyFileBytes = null
                                    keyFileName = null
                                },
                                enabled = !isDecrypting
                            ) {
                                Text("Clear")
                            }
                        }
                    }
                }

                if (showAdvancedFactors) {
                    SecretPasswordField(
                        state = secretKeyState,
                        label = "Secret Key (Optional, DB1-...)",
                        enabled = !isDecrypting,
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
                                            keyFileBytes?.close()
                                            keyFileBytes = res.keyFileBytes
                                            keyFileName = res.displayName
                                        }
                                        is KeyFileImportResult.Error -> errorMessage = res.message
                                        is KeyFileImportResult.FileTooLarge -> errorMessage = "Key file too large."
                                        KeyFileImportResult.Cancelled -> Unit
                                    }
                                }
                            },
                            enabled = !isDecrypting,
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(keyFileName ?: "Select Key File")
                        }
                        if (keyFileBytes != null) {
                            TextButton(
                                onClick = {
                                    keyFileBytes?.close()
                                    keyFileBytes = null
                                    keyFileName = null
                                }
                            ) { Text("Clear") }
                        }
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
                    TextButton(onClick = onCancel, enabled = !isDecrypting) { Text("Cancel") }
                    Spacer(Modifier.width(8.dp))
                    Button(onClick = ::submitDecrypt, enabled = !isDecrypting) {
                        if (isDecrypting) {
                            CircularProgressIndicator(strokeWidth = 2.dp, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(8.dp))
                        }
                        Text(if (isDecrypting) "Decrypting..." else "Compare Vaults")
                    }
                }
            }
        }
    }
}

@Composable
private fun VaultDiffMergeDialog(
    container: DeadboltAppContainer,
    state: PendingImportUiState.ReadyToMerge,
    onCancel: () -> Unit,
    onMerged: (MergeSummary) -> Unit,
    onShowMessage: (String) -> Unit
) {
    val scope = rememberCoroutineScope()
    val diff: VaultDiffSummary = state.diffSummary
    val secColors = DeadboltThemeTokens.securityColors

    val resolutions = remember(diff.conflicts) {
        mutableStateMapOf<VaultUuid, ConflictResolution>().apply {
            diff.conflicts.forEach { conflict ->
                put(conflict.uuid, ConflictResolution.KEEP_NEWER_ARCHIVE_OLDER)
            }
        }
    }
    var isMerging by remember { mutableStateOf(false) }
    var mergeError by remember { mutableStateOf<String?>(null) }

    SecureDialog(
        onDismissRequest = { if (!isMerging) onCancel() },
        dismissOnBackPress = !isMerging,
        dismissOnClickOutside = !isMerging
    ) {
        Surface(
            shape = RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 6.dp,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = 640.dp)
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(20.dp)
            ) {
                Text(
                    text = "Review Merge Changes",
                    style = MaterialTheme.typography.titleLarge
                )
                Text(
                    text = "Comparing local vault against ${state.displayName} (${diff.remoteDatabaseName}). No changes are written until you tap Merge.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                // Color-Coded Summary Pills
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    DiffCountBadge(
                        label = "+${diff.addedEntries.size} New",
                        containerColor = secColors.verifiedContainer,
                        contentColor = secColors.onVerifiedContainer,
                        modifier = Modifier.weight(1f)
                    )
                    DiffCountBadge(
                        label = "~${diff.updatedEntries.size} Updated",
                        containerColor = MaterialTheme.colorScheme.primaryContainer,
                        contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                        modifier = Modifier.weight(1f)
                    )
                }
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    DiffCountBadge(
                        label = "-${diff.deletedEntries.size} Deleted",
                        containerColor = secColors.dangerContainer,
                        contentColor = secColors.onDangerContainer,
                        modifier = Modifier.weight(1f)
                    )
                    DiffCountBadge(
                        label = "!${diff.conflicts.size} Conflicts",
                        containerColor = secColors.warningContainer,
                        contentColor = secColors.onWarningContainer,
                        modifier = Modifier.weight(1f)
                    )
                }

                if (!diff.hasChanges && diff.resurrectedEntries.isEmpty()) {
                    Surface(
                        color = secColors.verifiedContainer,
                        contentColor = secColors.onVerifiedContainer,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = "Vaults are already in sync \u2014 zero entry differences detected.",
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.padding(12.dp)
                        )
                    }
                } else {
                    if (diff.addedEntries.isNotEmpty()) {
                        DiffSectionList("New Entries From Backup", diff.addedEntries)
                    }
                    if (diff.updatedEntries.isNotEmpty()) {
                        DiffSectionList("Fast-Forward Updates", diff.updatedEntries)
                    }
                    if (diff.deletedEntries.isNotEmpty()) {
                        DiffSectionList("Deleted Remotely (Tombstone)", diff.deletedEntries)
                    }
                    if (diff.resurrectedEntries.isNotEmpty()) {
                        DiffSectionList("Kept Locally (Edited After Delete)", diff.resurrectedEntries)
                    }
                    if (diff.conflicts.isNotEmpty()) {
                        HorizontalDivider()
                        Text(
                            text = "Resolve Conflicts (${diff.conflicts.size})",
                            style = MaterialTheme.typography.titleMedium
                        )
                        diff.conflicts.forEach { conflict ->
                            ConflictResolutionCard(
                                conflict = conflict,
                                selected = resolutions[conflict.uuid]
                                    ?: ConflictResolution.KEEP_NEWER_ARCHIVE_OLDER,
                                onSelect = { choice -> resolutions[conflict.uuid] = choice },
                                enabled = !isMerging
                            )
                        }
                    }
                }

                if (mergeError != null) {
                    Surface(
                        color = MaterialTheme.colorScheme.errorContainer,
                        contentColor = MaterialTheme.colorScheme.onErrorContainer,
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = mergeError.orEmpty(),
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(10.dp)
                        )
                    }
                }

                Row(
                    horizontalArrangement = Arrangement.End,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    TextButton(onClick = onCancel, enabled = !isMerging) { Text("Cancel") }
                    Spacer(Modifier.width(8.dp))
                    Button(
                        onClick = {
                            if (isMerging) return@Button
                            isMerging = true
                            mergeError = null
                            scope.launch {
                                val res = container.sessionManager.applyPendingMerge(resolutions.toMap())
                                isMerging = false
                                res.onSuccess { summary ->
                                    onMerged(summary)
                                }.onFailure { err ->
                                    val msg = err.message ?: "Merge failed."
                                    mergeError = msg
                                    onShowMessage(msg)
                                }
                            }
                        },
                        enabled = !isMerging && diff.hasChanges
                    ) {
                        if (isMerging) {
                            CircularProgressIndicator(strokeWidth = 2.dp, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(8.dp))
                        }
                        Text(if (isMerging) "Merging..." else "Merge & Save Vault")
                    }
                }
            }
        }
    }
}

@Composable
private fun DiffCountBadge(
    label: String,
    containerColor: Color,
    contentColor: Color,
    modifier: Modifier = Modifier
) {
    Surface(
        color = containerColor,
        contentColor = contentColor,
        shape = RoundedCornerShape(10.dp),
        modifier = modifier
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelLarge,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)
        )
    }
}

@Composable
private fun DiffSectionList(
    title: String,
    items: List<DiffEntryItem>
) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(text = title, style = MaterialTheme.typography.titleSmall)
        items.take(6).forEach { item ->
            Text(
                text = "\u2022 ${item.title}" + if (item.username.isNotBlank()) " (${item.username})" else "",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        if (items.size > 6) {
            Text(
                text = "...and ${items.size - 6} more",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun ConflictResolutionCard(
    conflict: EntryConflict,
    selected: ConflictResolution,
    onSelect: (ConflictResolution) -> Unit,
    enabled: Boolean
) {
    val secColors = DeadboltThemeTokens.securityColors
    Surface(
        color = secColors.warningContainer.copy(alpha = 0.45f),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            verticalArrangement = Arrangement.spacedBy(6.dp),
            modifier = Modifier.padding(12.dp)
        ) {
            Text(
                text = conflict.localTitle.ifBlank { conflict.remoteTitle.ifBlank { "Untitled Entry" } },
                style = MaterialTheme.typography.titleSmall
            )
            Text(
                text = "Changed fields: ${conflict.changedFields.joinToString(", ")}",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(
                text = "Local: ${TimestampFormatter.formatDateTimeUtc(conflict.localLastModified)} \u2022 " +
                    "Backup: ${TimestampFormatter.formatDateTimeUtc(conflict.remoteLastModified)}",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            val options = listOf(
                ConflictResolution.KEEP_NEWER_ARCHIVE_OLDER to "Keep newer, archive older in History (Recommended)",
                ConflictResolution.KEEP_LOCAL_ARCHIVE_REMOTE to "Keep local, archive backup in History",
                ConflictResolution.KEEP_REMOTE_ARCHIVE_LOCAL to "Keep backup, archive local in History",
                ConflictResolution.KEEP_BOTH_AS_DUPLICATE to "Keep both as separate entries"
            )
            options.forEach { (resolution, label) ->
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    RadioButton(
                        selected = selected == resolution,
                        onClick = { onSelect(resolution) },
                        enabled = enabled
                    )
                    Text(
                        text = label,
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
        }
    }
}

private fun formatMergeSummaryMessage(summary: MergeSummary): String {
    val parts = buildList {
        if (summary.addedCount > 0) add("${summary.addedCount} added")
        if (summary.updatedCount > 0) add("${summary.updatedCount} updated")
        if (summary.deletedCount > 0) add("${summary.deletedCount} deleted")
        if (summary.resolvedConflictsCount > 0) add("${summary.resolvedConflictsCount} conflicts resolved")
    }
    return if (parts.isEmpty()) {
        "Merge completed."
    } else {
        "Merge saved: ${parts.joinToString(", ")}."
    }
}
