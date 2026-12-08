package com.skal.deadbolt.shared.ui.vault

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import com.skal.deadbolt.shared.session.VaultGroupItem
import com.skal.deadbolt.shared.session.VaultUiSummary
import com.skal.deadbolt.shared.ui.components.DeadboltTextField
import com.skal.deadbolt.shared.ui.components.DisplayFormatting
import com.skal.deadbolt.shared.ui.components.SecureDialog
import com.skal.deadbolt.shared.ui.components.SecureModalBottomSheet
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
import com.skal.deadbolt.shared.ui.theme.deadboltPrimaryButtonColors
import kotlinx.coroutines.launch

@Composable
fun FolderPickerSheet(
    groups: List<VaultGroupItem>,
    selectedGroupUuid: VaultUuid?,
    excludedGroupUuids: Set<VaultUuid> = emptySet(),
    title: String = "Select Folder",
    onSelect: (VaultUuid) -> Unit,
    onDismiss: () -> Unit
) {
    val visibleGroups = remember(groups, excludedGroupUuids) {
        groups.filter { !it.isRecycleBin && it.uuid !in excludedGroupUuids }
    }

    SecureModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            verticalArrangement = Arrangement.spacedBy(12.dp),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp)
                .padding(bottom = 24.dp)
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleLarge
            )

            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(6.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 380.dp)
            ) {
                items(visibleGroups, key = { it.uuid.toHexString() }) { group ->
                    val isSelected = selectedGroupUuid == group.uuid ||
                        (selectedGroupUuid == null && group.isRoot)
                    val indentDp = (group.depth.coerceAtMost(6) * 16).dp
                    Surface(
                        color = if (isSelected) {
                            MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f)
                        } else {
                            MaterialTheme.colorScheme.surfaceContainerLow
                        },
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                onSelect(group.uuid)
                                onDismiss()
                            }
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = 14.dp + indentDp, end = 14.dp, top = 12.dp, bottom = 12.dp)
                        ) {
                            Icon(
                                imageVector = DeadboltIcons.Folder,
                                contentDescription = null,
                                tint = if (isSelected) {
                                    MaterialTheme.colorScheme.primary
                                } else {
                                    MaterialTheme.colorScheme.onSurfaceVariant
                                },
                                modifier = Modifier.size(20.dp)
                            )
                            Spacer(Modifier.width(12.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = if (group.isRoot) "Root (${group.name})" else group.name,
                                    style = MaterialTheme.typography.bodyLarge.copy(
                                        fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Normal
                                    ),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = DisplayFormatting.formatEntries(group.totalActiveEntryCount),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            if (isSelected) {
                                Icon(
                                    imageVector = DeadboltIcons.Check,
                                    contentDescription = "Selected",
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun FolderManagementSheet(
    container: DeadboltAppContainer,
    vaultSummary: VaultUiSummary,
    selectedGroupUuid: VaultUuid?,
    onSelectFolder: (VaultUuid?) -> Unit,
    onShowMessage: (String) -> Unit,
    onDismiss: () -> Unit
) {
    val scope = rememberCoroutineScope()
    val activeGroups = remember(vaultSummary.groups) {
        vaultSummary.groups.filter { !it.isRecycleBin }
    }

    var createParentUuid by remember { mutableStateOf<VaultUuid?>(null) }
    var renameTargetGroup by remember { mutableStateOf<VaultGroupItem?>(null) }
    var moveTargetGroup by remember { mutableStateOf<VaultGroupItem?>(null) }
    var deleteTargetGroup by remember { mutableStateOf<VaultGroupItem?>(null) }

    SecureModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            verticalArrangement = Arrangement.spacedBy(12.dp),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp)
                .padding(bottom = 24.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = "Folders",
                    style = MaterialTheme.typography.titleLarge
                )
                TextButton(
                    onClick = {
                        container.autoLockController.onUserInteraction()
                        createParentUuid = vaultSummary.rootGroupUuid
                    }
                ) {
                    Icon(
                        imageVector = DeadboltIcons.CreateNewFolder,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(Modifier.width(6.dp))
                    Text("New Folder")
                }
            }

            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(6.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 420.dp)
            ) {
                items(activeGroups, key = { it.uuid.toHexString() }) { group ->
                    val isSelected = if (selectedGroupUuid == null) {
                        group.isRoot
                    } else {
                        selectedGroupUuid == group.uuid
                    }
                    val indentDp = (group.depth.coerceAtMost(6) * 16).dp
                    var menuExpanded by remember(group.uuid) { mutableStateOf(false) }

                    Surface(
                        color = if (isSelected) {
                            MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f)
                        } else {
                            MaterialTheme.colorScheme.surfaceContainerLow
                        },
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                container.autoLockController.onUserInteraction()
                                onSelectFolder(if (group.isRoot) null else group.uuid)
                                onDismiss()
                            }
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = 14.dp + indentDp, end = 4.dp, top = 8.dp, bottom = 8.dp)
                        ) {
                            Icon(
                                imageVector = DeadboltIcons.Folder,
                                contentDescription = null,
                                tint = if (isSelected) {
                                    MaterialTheme.colorScheme.primary
                                } else {
                                    MaterialTheme.colorScheme.onSurfaceVariant
                                },
                                modifier = Modifier.size(20.dp)
                            )
                            Spacer(Modifier.width(12.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = if (group.isRoot) "All Folders" else group.name,
                                    style = MaterialTheme.typography.bodyLarge.copy(
                                        fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Normal
                                    ),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = DisplayFormatting.formatEntries(group.totalActiveEntryCount),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }

                            Box {
                                IconButton(
                                    onClick = {
                                        container.autoLockController.onUserInteraction()
                                        menuExpanded = true
                                    }
                                ) {
                                    Icon(
                                        imageVector = DeadboltIcons.MoreVert,
                                        contentDescription = "Folder actions",
                                        modifier = Modifier.size(18.dp)
                                    )
                                }
                                DropdownMenu(
                                    expanded = menuExpanded,
                                    onDismissRequest = { menuExpanded = false }
                                ) {
                                    DropdownMenuItem(
                                        text = { Text("New Subfolder") },
                                        leadingIcon = {
                                            Icon(DeadboltIcons.CreateNewFolder, contentDescription = null, modifier = Modifier.size(18.dp))
                                        },
                                        onClick = {
                                            menuExpanded = false
                                            createParentUuid = group.uuid
                                        }
                                    )
                                    if (!group.isRoot) {
                                        DropdownMenuItem(
                                            text = { Text("Rename") },
                                            leadingIcon = {
                                                Icon(DeadboltIcons.Edit, contentDescription = null, modifier = Modifier.size(18.dp))
                                            },
                                            onClick = {
                                                menuExpanded = false
                                                renameTargetGroup = group
                                            }
                                        )
                                        DropdownMenuItem(
                                            text = { Text("Move Folder") },
                                            leadingIcon = {
                                                Icon(DeadboltIcons.DriveFileMove, contentDescription = null, modifier = Modifier.size(18.dp))
                                            },
                                            onClick = {
                                                menuExpanded = false
                                                moveTargetGroup = group
                                            }
                                        )
                                        DropdownMenuItem(
                                            text = {
                                                Text(
                                                    "Delete Folder",
                                                    color = MaterialTheme.colorScheme.error
                                                )
                                            },
                                            leadingIcon = {
                                                Icon(
                                                    DeadboltIcons.Delete,
                                                    contentDescription = null,
                                                    tint = MaterialTheme.colorScheme.error,
                                                    modifier = Modifier.size(18.dp)
                                                )
                                            },
                                            onClick = {
                                                menuExpanded = false
                                                deleteTargetGroup = group
                                            }
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    val parentForNew = createParentUuid
    if (parentForNew != null) {
        FolderNameDialog(
            title = "New Folder",
            initialName = "",
            confirmLabel = "Create",
            onDismiss = { createParentUuid = null },
            onConfirm = { cleanName ->
                createParentUuid = null
                scope.launch {
                    container.sessionManager.createGroup(cleanName, parentGroupUuid = parentForNew)
                        .onSuccess { onShowMessage("Folder \"$cleanName\" created.") }
                        .onFailure { onShowMessage(it.message ?: "Failed to create folder.") }
                }
            }
        )
    }

    val renaming = renameTargetGroup
    if (renaming != null) {
        FolderNameDialog(
            title = "Rename Folder",
            initialName = renaming.name,
            confirmLabel = "Rename",
            onDismiss = { renameTargetGroup = null },
            onConfirm = { cleanName ->
                renameTargetGroup = null
                scope.launch {
                    container.sessionManager.renameGroup(renaming.uuid, cleanName)
                        .onSuccess { onShowMessage("Folder renamed to \"$cleanName\".") }
                        .onFailure { onShowMessage(it.message ?: "Failed to rename folder.") }
                }
            }
        )
    }

    val moving = moveTargetGroup
    if (moving != null) {
        val excluded = remember(vaultSummary, moving.uuid) {
            vaultSummary.descendantGroupUuids(moving.uuid)
        }
        FolderPickerSheet(
            groups = activeGroups,
            selectedGroupUuid = moving.parentUuid,
            excludedGroupUuids = excluded,
            title = "Move \"${moving.name}\" To",
            onSelect = { newParentUuid ->
                moveTargetGroup = null
                scope.launch {
                    container.sessionManager.moveGroup(moving.uuid, newParentUuid)
                        .onSuccess { onShowMessage("Folder moved.") }
                        .onFailure { onShowMessage(it.message ?: "Failed to move folder.") }
                }
            },
            onDismiss = { moveTargetGroup = null }
        )
    }

    val deleting = deleteTargetGroup
    if (deleting != null) {
        SecureDialog(onDismissRequest = { deleteTargetGroup = null }) {
            Surface(
                shape = RoundedCornerShape(20.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                tonalElevation = 6.dp,
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                    modifier = Modifier.padding(20.dp)
                ) {
                    Text(
                        text = "Move \"${deleting.name}\" to Trash?",
                        style = MaterialTheme.typography.titleLarge
                    )
                    Text(
                        text = "This folder and its ${DisplayFormatting.formatEntries(deleting.totalActiveEntryCount)} " +
                            "will move to Trash. You can restore entries or empty Trash later.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(
                        horizontalArrangement = Arrangement.End,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        TextButton(onClick = { deleteTargetGroup = null }) {
                            Text("Cancel")
                        }
                        Spacer(Modifier.width(8.dp))
                        Button(
                            onClick = {
                                deleteTargetGroup = null
                                scope.launch {
                                    container.sessionManager.deleteGroup(deleting.uuid, permanent = false)
                                        .onSuccess {
                                            if (selectedGroupUuid == deleting.uuid) {
                                                onSelectFolder(null)
                                            }
                                            onShowMessage("Folder moved to Trash.")
                                        }
                                        .onFailure { onShowMessage(it.message ?: "Failed to delete folder.") }
                                }
                            },
                            colors = ButtonDefaults.buttonColors(
                                containerColor = MaterialTheme.colorScheme.error,
                                contentColor = MaterialTheme.colorScheme.onError
                            )
                        ) {
                            Text("Move to Trash")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun FolderNameDialog(
    title: String,
    initialName: String,
    confirmLabel: String,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit
) {
    var name by remember(initialName) { mutableStateOf(initialName) }
    var errorText by remember { mutableStateOf<String?>(null) }

    SecureDialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.surfaceContainer,
            tonalElevation = 6.dp,
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier.padding(20.dp)
            ) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleLarge
                )
                DeadboltTextField(
                    value = name,
                    onValueChange = {
                        name = it
                        errorText = null
                    },
                    label = "Folder Name",
                    placeholder = "e.g., Work, Finance, Travel",
                    supportingText = errorText,
                    isError = errorText != null
                )
                Row(
                    horizontalArrangement = Arrangement.End,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    TextButton(onClick = onDismiss) {
                        Text("Cancel")
                    }
                    Spacer(Modifier.width(8.dp))
                    Button(
                        onClick = {
                            val clean = name.trim()
                            if (clean.isEmpty()) {
                                errorText = "Folder name cannot be empty."
                            } else {
                                onConfirm(clean)
                            }
                        },
                        colors = deadboltPrimaryButtonColors()
                    ) {
                        Text(confirmLabel)
                    }
                }
            }
        }
    }
}
