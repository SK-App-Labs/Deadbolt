package com.skal.deadbolt.shared.ui.backup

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
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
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
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import com.skal.deadbolt.shared.session.CsvImportPreviewUiState
import com.skal.deadbolt.shared.session.VaultSessionState
import com.skal.deadbolt.shared.ui.components.DisplayFormatting
import com.skal.deadbolt.shared.ui.components.SecureModalBottomSheet
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
import com.skal.deadbolt.shared.ui.theme.deadboltPrimaryButtonColors
import com.skal.deadbolt.shared.ui.vault.FolderPickerSheet
import kotlinx.coroutines.launch

@Composable
fun CsvImportPreviewSheet(
    container: DeadboltAppContainer,
    unlockedState: VaultSessionState.Unlocked,
    preview: CsvImportPreviewUiState,
    onShowMessage: (String) -> Unit
) {
    val scope = rememberCoroutineScope()
    var selectedTargetGroupUuid by remember(unlockedState.vaultSnapshot.rootGroupUuid) {
        mutableStateOf<VaultUuid?>(unlockedState.vaultSnapshot.rootGroupUuid)
    }
    var showFolderPicker by remember { mutableStateOf(false) }
    var isCommitting by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }

    val selectedFolderName = remember(unlockedState.vaultSnapshot.groups, selectedTargetGroupUuid) {
        unlockedState.vaultSnapshot.groups.firstOrNull { it.uuid == selectedTargetGroupUuid }?.pathLabel
            ?: "Root"
    }

    SecureModalBottomSheet(
        onDismissRequest = {
            if (!isCommitting) {
                scope.launch { container.sessionManager.cancelPendingCsvImport() }
            }
        },
        dismissOnBackPress = !isCommitting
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
                    text = "Offline CSV Import Preview",
                    style = MaterialTheme.typography.titleLarge
                )
                IconButton(
                    enabled = !isCommitting,
                    onClick = { scope.launch { container.sessionManager.cancelPendingCsvImport() } }
                ) {
                    Icon(DeadboltIcons.Close, contentDescription = "Close")
                }
            }

            Surface(
                shape = RoundedCornerShape(14.dp),
                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.padding(14.dp)
                ) {
                    Text(
                        text = preview.displayName,
                        style = MaterialTheme.typography.titleSmall,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = "Detected format: ${preview.detectedFormat.displayName}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary
                    )
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Text(
                        text = "${DisplayFormatting.formatEntries(preview.entryCount)} ready to import" +
                            if (preview.folderCount > 0) " \u2022 ${DisplayFormatting.pluralize(preview.folderCount, "folder")}" else "",
                        style = MaterialTheme.typography.bodyMedium
                    )
                    if (preview.skippedRows > 0) {
                        Text(
                            text = "${preview.skippedRows} empty rows skipped",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    if (preview.sampleTitles.isNotEmpty()) {
                        Text(
                            text = "Preview: ${preview.sampleTitles.joinToString(", ")}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }

            // Target folder selector
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(enabled = !isCommitting) { showFolderPicker = true }
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp)
                ) {
                    Icon(
                        imageVector = DeadboltIcons.Folder,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(20.dp)
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Import Destination Folder",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Text(
                            text = selectedFolderName,
                            style = MaterialTheme.typography.bodyMedium
                        )
                    }
                    Icon(
                        imageVector = DeadboltIcons.ChevronRight,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }

            Text(
                text = "Parsed 100% offline in volatile memory. Imported CSV secrets are wiped immediately after import or cancellation. Delete the unencrypted CSV file from your device afterward.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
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
                TextButton(
                    enabled = !isCommitting,
                    onClick = { scope.launch { container.sessionManager.cancelPendingCsvImport() } }
                ) {
                    Text("Cancel")
                }
                Spacer(Modifier.width(8.dp))
                Button(
                    enabled = !isCommitting,
                    onClick = {
                        isCommitting = true
                        errorMessage = null
                        scope.launch {
                            val res = container.sessionManager.commitPendingCsvImport(selectedTargetGroupUuid)
                            isCommitting = false
                            res.onSuccess { stats ->
                                val folderNote = if (stats.createdFoldersCount > 0) {
                                    " across ${DisplayFormatting.pluralize(stats.createdFoldersCount, "new folder")}"
                                } else {
                                    ""
                                }
                                onShowMessage("Imported ${DisplayFormatting.formatEntries(stats.importedCount)}$folderNote.")
                            }.onFailure { err ->
                                errorMessage = err.message ?: "Failed to import CSV entries."
                            }
                        }
                    },
                    colors = deadboltPrimaryButtonColors(),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    if (isCommitting) {
                        CircularProgressIndicator(strokeWidth = 2.dp, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Importing...")
                    } else {
                        Text("Import ${preview.entryCount} Entries")
                    }
                }
            }

            Spacer(Modifier.height(8.dp))
        }
    }

    if (showFolderPicker) {
        FolderPickerSheet(
            groups = unlockedState.vaultSnapshot.groups,
            selectedGroupUuid = selectedTargetGroupUuid,
            title = "Select Import Destination",
            onSelect = { uuid ->
                selectedTargetGroupUuid = uuid
                showFolderPicker = false
            },
            onDismiss = { showFolderPicker = false }
        )
    }
}
