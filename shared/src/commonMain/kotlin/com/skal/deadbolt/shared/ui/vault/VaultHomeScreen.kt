package com.skal.deadbolt.shared.ui.vault

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.vault.model.EntryCategory
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import com.skal.deadbolt.shared.session.EntryListItem
import com.skal.deadbolt.shared.session.VaultFilterChip
import com.skal.deadbolt.shared.session.VaultSessionState
import com.skal.deadbolt.shared.ui.adaptive.WindowWidthClass
import com.skal.deadbolt.shared.ui.components.SecureDialog
import com.skal.deadbolt.shared.ui.components.ZeroNetworkBadge
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
import com.skal.deadbolt.shared.ui.theme.DeadboltThemeTokens
import kotlinx.coroutines.launch

private sealed interface VaultPaneMode {
    data object ListOnly : VaultPaneMode
    data class Detail(val uuid: VaultUuid) : VaultPaneMode
    data class Editor(val uuid: VaultUuid?) : VaultPaneMode
}

@Composable
fun VaultHomeScreen(
    container: DeadboltAppContainer,
    unlockedState: VaultSessionState.Unlocked,
    widthClass: WindowWidthClass,
    pendingGeneratedPassword: SecretChars?,
    onConsumePendingGeneratedPassword: () -> Unit,
    onOpenBackupDialog: () -> Unit,
    onStartImportBackup: () -> Unit,
    onShowMessage: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val scope = rememberCoroutineScope()
    var searchQuery by rememberSaveable { mutableStateOf("") }
    var activeFilter by rememberSaveable { mutableStateOf(VaultFilterChip.ALL) }
    var paneMode by remember { mutableStateOf<VaultPaneMode>(VaultPaneMode.ListOnly) }
    var showEmptyRecycleBinDialog by remember { mutableStateOf(false) }

    // Hand off a newly generated password directly into the Entry Editor in Create mode.
    LaunchedEffect(pendingGeneratedPassword) {
        if (pendingGeneratedPassword != null && !pendingGeneratedPassword.isDestroyed) {
            paneMode = VaultPaneMode.Editor(uuid = null)
        }
    }

    // If the currently viewed entry was permanently deleted, fall back cleanly to ListOnly.
    val allUuids = remember(unlockedState.vaultSnapshot.entries) {
        unlockedState.vaultSnapshot.entries.map { it.uuid }.toSet()
    }
    LaunchedEffect(allUuids, paneMode) {
        val current = paneMode
        if (current is VaultPaneMode.Detail && current.uuid !in allUuids) {
            paneMode = VaultPaneMode.ListOnly
        } else if (current is VaultPaneMode.Editor && current.uuid != null && current.uuid !in allUuids) {
            paneMode = VaultPaneMode.ListOnly
        }
    }

    val filteredEntries = remember(unlockedState.vaultSnapshot, searchQuery, activeFilter) {
        unlockedState.vaultSnapshot.filterEntries(searchQuery, activeFilter)
    }

    val isExpanded = widthClass == WindowWidthClass.EXPANDED

    if (isExpanded) {
        Row(modifier = modifier.fillMaxSize()) {
            Box(
                modifier = Modifier
                    .weight(0.42f)
                    .fillMaxHeight()
            ) {
                VaultListPane(
                    unlockedState = unlockedState,
                    filteredEntries = filteredEntries,
                    searchQuery = searchQuery,
                    onSearchQueryChange = {
                        container.autoLockController.onUserInteraction()
                        searchQuery = it
                    },
                    activeFilter = activeFilter,
                    onFilterSelected = {
                        container.autoLockController.onUserInteraction()
                        activeFilter = it
                    },
                    selectedUuid = when (val m = paneMode) {
                        is VaultPaneMode.Detail -> m.uuid
                        is VaultPaneMode.Editor -> m.uuid
                        VaultPaneMode.ListOnly -> null
                    },
                    onSelectEntry = { uuid ->
                        container.autoLockController.onUserInteraction()
                        paneMode = VaultPaneMode.Detail(uuid)
                    },
                    onCreateNewEntry = {
                        container.autoLockController.onUserInteraction()
                        paneMode = VaultPaneMode.Editor(uuid = null)
                    },
                    onCopyUsername = { uuid ->
                        scope.launch {
                            if (!container.sessionManager.copyEntryUsername(uuid)) {
                                onShowMessage("Entry has no username to copy.")
                            }
                        }
                    },
                    onCopyPassword = { uuid ->
                        scope.launch {
                            if (!container.sessionManager.copyEntryPassword(uuid)) {
                                onShowMessage("Entry has no password to copy.")
                            }
                        }
                    },
                    onOpenBackupDialog = onOpenBackupDialog,
                    onStartImportBackup = onStartImportBackup,
                    onRequestEmptyRecycleBin = { showEmptyRecycleBinDialog = true },
                    showFab = activeFilter != VaultFilterChip.RECYCLE_BIN
                )
            }

            VerticalDivider()

            Box(
                modifier = Modifier
                    .weight(0.58f)
                    .fillMaxHeight()
            ) {
                when (val mode = paneMode) {
                    VaultPaneMode.ListOnly -> ExpandedDetailEmptyState(
                        onCreateNewEntry = {
                            container.autoLockController.onUserInteraction()
                            paneMode = VaultPaneMode.Editor(uuid = null)
                        }
                    )

                    is VaultPaneMode.Detail -> EntryDetailScreen(
                        container = container,
                        unlockedState = unlockedState,
                        entryUuid = mode.uuid,
                        showBackButton = false,
                        onBack = { paneMode = VaultPaneMode.ListOnly },
                        onEdit = { paneMode = VaultPaneMode.Editor(mode.uuid) },
                        onDeletedOrMoved = { msg ->
                            onShowMessage(msg)
                            paneMode = VaultPaneMode.ListOnly
                        },
                        onShowMessage = onShowMessage
                    )

                    is VaultPaneMode.Editor -> EntryEditorScreen(
                        container = container,
                        entryUuid = mode.uuid,
                        prefillPassword = if (mode.uuid == null) pendingGeneratedPassword else null,
                        onConsumedPrefillPassword = onConsumePendingGeneratedPassword,
                        onCancel = {
                            paneMode = if (mode.uuid != null) {
                                VaultPaneMode.Detail(mode.uuid)
                            } else {
                                VaultPaneMode.ListOnly
                            }
                        },
                        onSaved = { savedUuid ->
                            onShowMessage(if (mode.uuid == null) "Entry created and saved." else "Entry updated.")
                            paneMode = VaultPaneMode.Detail(savedUuid)
                        }
                    )
                }
            }
        }
    } else {
        Box(modifier = modifier.fillMaxSize()) {
            when (val mode = paneMode) {
                VaultPaneMode.ListOnly -> VaultListPane(
                    unlockedState = unlockedState,
                    filteredEntries = filteredEntries,
                    searchQuery = searchQuery,
                    onSearchQueryChange = {
                        container.autoLockController.onUserInteraction()
                        searchQuery = it
                    },
                    activeFilter = activeFilter,
                    onFilterSelected = {
                        container.autoLockController.onUserInteraction()
                        activeFilter = it
                    },
                    selectedUuid = null,
                    onSelectEntry = { uuid ->
                        container.autoLockController.onUserInteraction()
                        paneMode = VaultPaneMode.Detail(uuid)
                    },
                    onCreateNewEntry = {
                        container.autoLockController.onUserInteraction()
                        paneMode = VaultPaneMode.Editor(uuid = null)
                    },
                    onCopyUsername = { uuid ->
                        scope.launch {
                            if (!container.sessionManager.copyEntryUsername(uuid)) {
                                onShowMessage("Entry has no username to copy.")
                            }
                        }
                    },
                    onCopyPassword = { uuid ->
                        scope.launch {
                            if (!container.sessionManager.copyEntryPassword(uuid)) {
                                onShowMessage("Entry has no password to copy.")
                            }
                        }
                    },
                    onOpenBackupDialog = onOpenBackupDialog,
                    onStartImportBackup = onStartImportBackup,
                    onRequestEmptyRecycleBin = { showEmptyRecycleBinDialog = true },
                    showFab = activeFilter != VaultFilterChip.RECYCLE_BIN
                )

                is VaultPaneMode.Detail -> EntryDetailScreen(
                    container = container,
                    unlockedState = unlockedState,
                    entryUuid = mode.uuid,
                    showBackButton = true,
                    onBack = { paneMode = VaultPaneMode.ListOnly },
                    onEdit = { paneMode = VaultPaneMode.Editor(mode.uuid) },
                    onDeletedOrMoved = { msg ->
                        onShowMessage(msg)
                        paneMode = VaultPaneMode.ListOnly
                    },
                    onShowMessage = onShowMessage
                )

                is VaultPaneMode.Editor -> EntryEditorScreen(
                    container = container,
                    entryUuid = mode.uuid,
                    prefillPassword = if (mode.uuid == null) pendingGeneratedPassword else null,
                    onConsumedPrefillPassword = onConsumePendingGeneratedPassword,
                    onCancel = {
                        paneMode = if (mode.uuid != null) {
                            VaultPaneMode.Detail(mode.uuid)
                        } else {
                            VaultPaneMode.ListOnly
                        }
                    },
                    onSaved = { savedUuid ->
                        onShowMessage(if (mode.uuid == null) "Entry created and saved." else "Entry updated.")
                        paneMode = VaultPaneMode.Detail(savedUuid)
                    }
                )
            }
        }
    }

    if (showEmptyRecycleBinDialog) {
        SecureDialog(onDismissRequest = { showEmptyRecycleBinDialog = false }) {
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
                    Text(
                        text = "Empty Recycle Bin?",
                        style = MaterialTheme.typography.titleLarge
                    )
                    Text(
                        text = "This permanently deletes all ${unlockedState.vaultSnapshot.recycleBinCount} " +
                            "recycled item(s) and records KDBX deletion tombstones so future backup merges stay consistent. This cannot be undone.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(
                        horizontalArrangement = Arrangement.End,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        TextButton(onClick = { showEmptyRecycleBinDialog = false }) {
                            Text("Cancel")
                        }
                        Spacer(Modifier.width(8.dp))
                        Button(
                            onClick = {
                                showEmptyRecycleBinDialog = false
                                scope.launch {
                                    val res = container.sessionManager.emptyRecycleBin()
                                    res.onSuccess { count ->
                                        onShowMessage("Permanently deleted $count recycled item(s).")
                                    }.onFailure { err ->
                                        onShowMessage(err.message ?: "Failed to empty Recycle Bin.")
                                    }
                                }
                            },
                            colors = ButtonDefaults.buttonColors(
                                containerColor = MaterialTheme.colorScheme.error,
                                contentColor = MaterialTheme.colorScheme.onError
                            )
                        ) {
                            Text("Delete Permanently")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun VaultListPane(
    unlockedState: VaultSessionState.Unlocked,
    filteredEntries: List<EntryListItem>,
    searchQuery: String,
    onSearchQueryChange: (String) -> Unit,
    activeFilter: VaultFilterChip,
    onFilterSelected: (VaultFilterChip) -> Unit,
    selectedUuid: VaultUuid?,
    onSelectEntry: (VaultUuid) -> Unit,
    onCreateNewEntry: () -> Unit,
    onCopyUsername: (VaultUuid) -> Unit,
    onCopyPassword: (VaultUuid) -> Unit,
    onOpenBackupDialog: () -> Unit,
    onStartImportBackup: () -> Unit,
    onRequestEmptyRecycleBin: () -> Unit,
    showFab: Boolean
) {
    val snapshot = unlockedState.vaultSnapshot
    val secColors = DeadboltThemeTokens.securityColors

    Box(modifier = Modifier.fillMaxSize()) {
        Column(modifier = Modifier.fillMaxSize()) {
            // Persistent Search Bar
            OutlinedTextField(
                value = searchQuery,
                onValueChange = onSearchQueryChange,
                placeholder = { Text("Search titles, usernames, URLs, tags") },
                leadingIcon = {
                    Icon(
                        imageVector = DeadboltIcons.Search,
                        contentDescription = null
                    )
                },
                trailingIcon = {
                    if (searchQuery.isNotEmpty()) {
                        IconButton(onClick = { onSearchQueryChange("") }) {
                            Icon(
                                imageVector = DeadboltIcons.Close,
                                contentDescription = "Clear search"
                            )
                        }
                    }
                },
                singleLine = true,
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 10.dp)
            )

            // Filter Chips Row
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
                    .padding(horizontal = 16.dp)
            ) {
                VaultFilterChip.entries.forEach { chip ->
                    val label = when (chip) {
                        VaultFilterChip.ALL -> "All (${snapshot.entryCount})"
                        VaultFilterChip.LOGINS -> "Logins"
                        VaultFilterChip.CARDS -> "Cards"
                        VaultFilterChip.NOTES -> "Notes"
                        VaultFilterChip.IDENTITIES -> "Identities"
                        VaultFilterChip.PASSKEYS -> "Passkeys"
                        VaultFilterChip.RECYCLE_BIN -> "Recycle Bin (${snapshot.recycleBinCount})"
                    }
                    FilterChip(
                        selected = activeFilter == chip,
                        onClick = { onFilterSelected(chip) },
                        label = { Text(label) }
                    )
                }
            }

            Spacer(Modifier.height(6.dp))
            HorizontalDivider()

            LazyColumn(
                contentPadding = PaddingValues(
                    start = 16.dp,
                    end = 16.dp,
                    top = 12.dp,
                    bottom = 88.dp
                ),
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.fillMaxSize()
            ) {
                item {
                    ZeroNetworkBadge(hardwareTier = unlockedState.hardwareTier)
                }

                if (unlockedState.backupState.changesSinceLastExport > 0) {
                    item {
                        Surface(
                            color = secColors.warningContainer,
                            contentColor = secColors.onWarningContainer,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable(onClick = onOpenBackupDialog)
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                                modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp)
                            ) {
                                Text(
                                    text = "${unlockedState.backupState.changesSinceLastExport} change(s) not yet backed up",
                                    style = MaterialTheme.typography.bodyMedium,
                                    modifier = Modifier.weight(1f)
                                )
                                Text(
                                    text = "Back Up",
                                    style = MaterialTheme.typography.labelLarge
                                )
                            }
                        }
                    }
                }

                if (activeFilter == VaultFilterChip.RECYCLE_BIN && snapshot.recycleBinCount > 0) {
                    item {
                        Surface(
                            color = secColors.dangerContainer,
                            contentColor = secColors.onDangerContainer,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                                modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp)
                            ) {
                                Text(
                                    text = "Items here can be restored or permanently purged.",
                                    style = MaterialTheme.typography.bodySmall,
                                    modifier = Modifier.weight(1f)
                                )
                                TextButton(onClick = onRequestEmptyRecycleBin) {
                                    Text(
                                        text = "Empty Bin",
                                        color = secColors.onDangerContainer
                                    )
                                }
                            }
                        }
                    }
                }

                if (filteredEntries.isEmpty()) {
                    item {
                        VaultEmptyStateCard(
                            hasAnyActiveEntries = snapshot.entryCount > 0,
                            activeFilter = activeFilter,
                            hasQuery = searchQuery.isNotBlank(),
                            onCreateNewEntry = onCreateNewEntry,
                            onStartImportBackup = onStartImportBackup,
                            onClearFilters = {
                                onSearchQueryChange("")
                                onFilterSelected(VaultFilterChip.ALL)
                            }
                        )
                    }
                } else {
                    items(filteredEntries, key = { it.uuid.toHexString() }) { entry ->
                        VaultEntryCard(
                            item = entry,
                            selected = selectedUuid == entry.uuid,
                            onClick = { onSelectEntry(entry.uuid) },
                            onCopyUsername = { onCopyUsername(entry.uuid) },
                            onCopyPassword = { onCopyPassword(entry.uuid) }
                        )
                    }
                }
            }
        }

        if (showFab) {
            FloatingActionButton(
                onClick = onCreateNewEntry,
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .padding(16.dp)
            ) {
                Icon(
                    imageVector = DeadboltIcons.Add,
                    contentDescription = "New Vault Entry"
                )
            }
        }
    }
}

@Composable
private fun VaultEntryCard(
    item: EntryListItem,
    selected: Boolean,
    onClick: () -> Unit,
    onCopyUsername: () -> Unit,
    onCopyPassword: () -> Unit
) {
    val border = if (selected) {
        BorderStroke(2.dp, MaterialTheme.colorScheme.primary)
    } else {
        BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.45f))
    }

    Card(
        onClick = onClick,
        border = border,
        colors = CardDefaults.cardColors(
            containerColor = if (selected) {
                MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.25f)
            } else {
                MaterialTheme.colorScheme.surface
            }
        ),
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp)
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(3.dp),
                modifier = Modifier.weight(1f)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text(
                        text = item.title.ifBlank { "Untitled Entry" },
                        style = MaterialTheme.typography.titleSmall,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                    if (item.hasOtp) {
                        Surface(
                            color = MaterialTheme.colorScheme.tertiaryContainer,
                            contentColor = MaterialTheme.colorScheme.onTertiaryContainer,
                            shape = RoundedCornerShape(6.dp)
                        ) {
                            Text(
                                text = "TOTP",
                                style = MaterialTheme.typography.labelSmall,
                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                            )
                        }
                    }
                }

                if (item.username.isNotBlank()) {
                    Text(
                        text = item.username,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                val metaParts = buildList {
                    add(categoryDisplayLabel(item.category))
                    extractHostPreview(item.url)?.let { add(it) }
                    if (item.tags.isNotEmpty()) {
                        add(item.tags.take(2).joinToString(" \u2022 ") { "#$it" })
                    }
                }
                Text(
                    text = metaParts.joinToString(" \u2022 "),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            if (!item.inRecycleBin) {
                if (item.username.isNotBlank()) {
                    IconButton(onClick = onCopyUsername) {
                        Icon(
                            imageVector = DeadboltIcons.Person,
                            contentDescription = "Copy username",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(20.dp)
                        )
                    }
                }
                IconButton(onClick = onCopyPassword) {
                    Icon(
                        imageVector = DeadboltIcons.ContentCopy,
                        contentDescription = "Copy password",
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(20.dp)
                    )
                }
            }
        }
    }
}

@Composable
private fun VaultEmptyStateCard(
    hasAnyActiveEntries: Boolean,
    activeFilter: VaultFilterChip,
    hasQuery: Boolean,
    onCreateNewEntry: () -> Unit,
    onStartImportBackup: () -> Unit,
    onClearFilters: () -> Unit
) {
    Surface(
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            verticalArrangement = Arrangement.spacedBy(10.dp),
            modifier = Modifier.padding(20.dp)
        ) {
            if (!hasAnyActiveEntries && activeFilter != VaultFilterChip.RECYCLE_BIN && !hasQuery) {
                Text(
                    text = "Your offline vault is ready",
                    style = MaterialTheme.typography.titleMedium
                )
                Text(
                    text = "Add your first login, card, or secure note \u2014 or import and merge an existing encrypted KDBX 4 backup.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Row(
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Button(
                        onClick = onCreateNewEntry,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Add First Entry")
                    }
                    OutlinedButton(
                        onClick = onStartImportBackup,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Import .kdbx")
                    }
                }
            } else if (activeFilter == VaultFilterChip.RECYCLE_BIN) {
                Text(
                    text = "Recycle Bin is empty",
                    style = MaterialTheme.typography.titleSmall
                )
                Text(
                    text = "Deleted entries appear here until you restore them or permanently purge them.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            } else {
                Text(
                    text = "No matching entries",
                    style = MaterialTheme.typography.titleSmall
                )
                Text(
                    text = "Try a different search query or reset your active category filter.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                OutlinedButton(onClick = onClearFilters) {
                    Text("Clear Search & Filters")
                }
            }
        }
    }
}

@Composable
private fun ExpandedDetailEmptyState(
    onCreateNewEntry: () -> Unit
) {
    Box(
        contentAlignment = Alignment.Center,
        modifier = Modifier
            .fillMaxSize()
            .padding(32.dp)
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Icon(
                imageVector = DeadboltIcons.Shield,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(40.dp)
            )
            Text(
                text = "Select an entry to inspect credentials",
                style = MaterialTheme.typography.titleMedium
            )
            Text(
                text = "Passwords remain masked until you explicitly reveal or copy them.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Button(onClick = onCreateNewEntry) {
                Icon(
                    imageVector = DeadboltIcons.Add,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(Modifier.width(8.dp))
                Text("New Vault Entry")
            }
        }
    }
}

internal fun categoryDisplayLabel(category: EntryCategory?): String = when (category) {
    EntryCategory.LOGIN -> "Login"
    EntryCategory.CARD -> "Card"
    EntryCategory.SECURE_NOTE -> "Secure Note"
    EntryCategory.IDENTITY -> "Identity"
    EntryCategory.PASSKEY -> "Passkey"
    null -> "Entry"
}

private fun extractHostPreview(rawUrl: String): String? {
    val trimmed = rawUrl.trim()
    if (trimmed.isEmpty()) return null
    val withoutScheme = trimmed
        .removePrefix("https://")
        .removePrefix("http://")
        .removePrefix("www.")
    return withoutScheme.substringBefore('/').takeIf { it.isNotBlank() }
}
