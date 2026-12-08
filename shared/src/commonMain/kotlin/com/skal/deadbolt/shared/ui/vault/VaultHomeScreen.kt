package com.skal.deadbolt.shared.ui.vault

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.font.FontWeight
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
import com.skal.deadbolt.shared.ui.components.DisplayFormatting
import com.skal.deadbolt.shared.ui.components.SecureDialog
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
import com.skal.deadbolt.shared.ui.theme.DeadboltThemeTokens
import com.skal.deadbolt.shared.ui.theme.deadboltPrimaryButtonColors
import kotlinx.coroutines.launch

sealed interface VaultRoute {
    data object List : VaultRoute
    data class Detail(val uuid: VaultUuid) : VaultRoute
    data class Editor(val uuid: VaultUuid?, val initialGroupUuid: VaultUuid? = null) : VaultRoute
}

@Composable
fun VaultHomeScreen(
    container: DeadboltAppContainer,
    unlockedState: VaultSessionState.Unlocked,
    widthClass: WindowWidthClass,
    vaultRoute: VaultRoute,
    onNavigate: (VaultRoute) -> Unit,
    pendingGeneratedPassword: SecretChars?,
    onConsumePendingGeneratedPassword: () -> Unit,
    onStartImportBackup: () -> Unit,
    onShowMessage: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val scope = rememberCoroutineScope()
    var searchQuery by rememberSaveable { mutableStateOf("") }
    var activeFilter by rememberSaveable { mutableStateOf(VaultFilterChip.ALL) }
    var selectedGroupHex by rememberSaveable { mutableStateOf<String?>(null) }
    var showFolderManagementSheet by remember { mutableStateOf(false) }
    var showEmptyRecycleBinDialog by remember { mutableStateOf(false) }

    val selectedGroupUuid = remember(unlockedState.vaultSnapshot.groups, selectedGroupHex) {
        val hex = selectedGroupHex ?: return@remember null
        unlockedState.vaultSnapshot.groups.firstOrNull { !it.isRoot && it.uuid.toHexString() == hex }?.uuid
    }

    LaunchedEffect(unlockedState.vaultSnapshot.groups, selectedGroupHex) {
        if (selectedGroupHex != null && selectedGroupUuid == null) {
            selectedGroupHex = null
        }
    }

    // Auto-reset Trash filter back to ALL if the Recycle Bin becomes empty.
    LaunchedEffect(unlockedState.vaultSnapshot.recycleBinCount, activeFilter) {
        if (activeFilter == VaultFilterChip.RECYCLE_BIN && unlockedState.vaultSnapshot.recycleBinCount == 0) {
            activeFilter = VaultFilterChip.ALL
        }
    }

    val filteredEntries = remember(unlockedState.vaultSnapshot, searchQuery, activeFilter, selectedGroupUuid) {
        unlockedState.vaultSnapshot.filterEntries(
            query = searchQuery,
            filter = activeFilter,
            selectedGroupUuid = selectedGroupUuid
        )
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
                    selectedGroupUuid = selectedGroupUuid,
                    onSelectGroup = { groupUuid ->
                        container.autoLockController.onUserInteraction()
                        selectedGroupHex = groupUuid?.toHexString()
                    },
                    onOpenFolderManager = {
                        container.autoLockController.onUserInteraction()
                        showFolderManagementSheet = true
                    },
                    selectedUuid = when (vaultRoute) {
                        is VaultRoute.Detail -> vaultRoute.uuid
                        is VaultRoute.Editor -> vaultRoute.uuid
                        VaultRoute.List -> null
                    },
                    onSelectEntry = { uuid ->
                        container.autoLockController.onUserInteraction()
                        onNavigate(VaultRoute.Detail(uuid))
                    },
                    onCreateNewEntry = {
                        container.autoLockController.onUserInteraction()
                        onNavigate(VaultRoute.Editor(uuid = null, initialGroupUuid = selectedGroupUuid))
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
                    onStartImportBackup = onStartImportBackup,
                    onRequestEmptyRecycleBin = { showEmptyRecycleBinDialog = true },
                    showFab = activeFilter != VaultFilterChip.RECYCLE_BIN
                )
            }

            VerticalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            Box(
                modifier = Modifier
                    .weight(0.58f)
                    .fillMaxHeight()
            ) {
                when (vaultRoute) {
                    VaultRoute.List -> ExpandedDetailEmptyState(
                        onCreateNewEntry = {
                            container.autoLockController.onUserInteraction()
                            onNavigate(VaultRoute.Editor(uuid = null, initialGroupUuid = selectedGroupUuid))
                        }
                    )

                    is VaultRoute.Detail -> EntryDetailScreen(
                        container = container,
                        unlockedState = unlockedState,
                        entryUuid = vaultRoute.uuid,
                        showBackButton = false,
                        onBack = { onNavigate(VaultRoute.List) },
                        onEdit = { onNavigate(VaultRoute.Editor(vaultRoute.uuid)) },
                        onDeletedOrMoved = { msg ->
                            onShowMessage(msg)
                            onNavigate(VaultRoute.List)
                        },
                        onShowMessage = onShowMessage
                    )

                    is VaultRoute.Editor -> EntryEditorScreen(
                        container = container,
                        entryUuid = vaultRoute.uuid,
                        groups = unlockedState.vaultSnapshot.groups,
                        initialGroupUuid = vaultRoute.initialGroupUuid,
                        prefillPassword = if (vaultRoute.uuid == null) pendingGeneratedPassword else null,
                        onConsumedPrefillPassword = onConsumePendingGeneratedPassword,
                        onCancel = {
                            onNavigate(
                                if (vaultRoute.uuid != null) {
                                    VaultRoute.Detail(vaultRoute.uuid)
                                } else {
                                    VaultRoute.List
                                }
                            )
                        },
                        onSaved = { savedUuid ->
                            onShowMessage(if (vaultRoute.uuid == null) "Entry created and saved." else "Entry updated.")
                            onNavigate(VaultRoute.Detail(savedUuid))
                        }
                    )
                }
            }
        }
    } else {
        Box(modifier = modifier.fillMaxSize()) {
            when (vaultRoute) {
                VaultRoute.List -> VaultListPane(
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
                    selectedGroupUuid = selectedGroupUuid,
                    onSelectGroup = { groupUuid ->
                        container.autoLockController.onUserInteraction()
                        selectedGroupHex = groupUuid?.toHexString()
                    },
                    onOpenFolderManager = {
                        container.autoLockController.onUserInteraction()
                        showFolderManagementSheet = true
                    },
                    selectedUuid = null,
                    onSelectEntry = { uuid ->
                        container.autoLockController.onUserInteraction()
                        onNavigate(VaultRoute.Detail(uuid))
                    },
                    onCreateNewEntry = {
                        container.autoLockController.onUserInteraction()
                        onNavigate(VaultRoute.Editor(uuid = null, initialGroupUuid = selectedGroupUuid))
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
                    onStartImportBackup = onStartImportBackup,
                    onRequestEmptyRecycleBin = { showEmptyRecycleBinDialog = true },
                    showFab = activeFilter != VaultFilterChip.RECYCLE_BIN
                )

                is VaultRoute.Detail -> EntryDetailScreen(
                    container = container,
                    unlockedState = unlockedState,
                    entryUuid = vaultRoute.uuid,
                    showBackButton = true,
                    onBack = { onNavigate(VaultRoute.List) },
                    onEdit = { onNavigate(VaultRoute.Editor(vaultRoute.uuid)) },
                    onDeletedOrMoved = { msg ->
                        onShowMessage(msg)
                        onNavigate(VaultRoute.List)
                    },
                    onShowMessage = onShowMessage
                )

                is VaultRoute.Editor -> EntryEditorScreen(
                    container = container,
                    entryUuid = vaultRoute.uuid,
                    groups = unlockedState.vaultSnapshot.groups,
                    initialGroupUuid = vaultRoute.initialGroupUuid,
                    prefillPassword = if (vaultRoute.uuid == null) pendingGeneratedPassword else null,
                    onConsumedPrefillPassword = onConsumePendingGeneratedPassword,
                    onCancel = {
                        onNavigate(
                            if (vaultRoute.uuid != null) {
                                VaultRoute.Detail(vaultRoute.uuid)
                            } else {
                                VaultRoute.List
                            }
                        )
                    },
                    onSaved = { savedUuid ->
                        onShowMessage(if (vaultRoute.uuid == null) "Entry created and saved." else "Entry updated.")
                        onNavigate(VaultRoute.Detail(savedUuid))
                    }
                )
            }
        }
    }

    if (showFolderManagementSheet) {
        FolderManagementSheet(
            container = container,
            vaultSummary = unlockedState.vaultSnapshot,
            selectedGroupUuid = selectedGroupUuid,
            onSelectFolder = { chosenUuid ->
                selectedGroupHex = chosenUuid?.toHexString()
                if (activeFilter == VaultFilterChip.RECYCLE_BIN && chosenUuid != null) {
                    activeFilter = VaultFilterChip.ALL
                }
            },
            onShowMessage = onShowMessage,
            onDismiss = { showFolderManagementSheet = false }
        )
    }

    if (showEmptyRecycleBinDialog) {
        SecureDialog(onDismissRequest = { showEmptyRecycleBinDialog = false }) {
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
                        text = "Empty Trash?",
                        style = MaterialTheme.typography.titleLarge
                    )
                    Text(
                        text = "This permanently deletes ${DisplayFormatting.formatItems(unlockedState.vaultSnapshot.recycleBinCount)} " +
                            "from Trash. These items will stay deleted if you merge older backups later. This cannot be undone.",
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
                                        onShowMessage("Permanently deleted ${DisplayFormatting.formatItems(count)}.")
                                    }.onFailure { err ->
                                        onShowMessage(err.message ?: "Failed to empty Trash.")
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
    selectedGroupUuid: VaultUuid?,
    onSelectGroup: (VaultUuid?) -> Unit,
    onOpenFolderManager: () -> Unit,
    selectedUuid: VaultUuid?,
    onSelectEntry: (VaultUuid) -> Unit,
    onCreateNewEntry: () -> Unit,
    onCopyUsername: (VaultUuid) -> Unit,
    onCopyPassword: (VaultUuid) -> Unit,
    onStartImportBackup: () -> Unit,
    onRequestEmptyRecycleBin: () -> Unit,
    showFab: Boolean
) {
    val snapshot = unlockedState.vaultSnapshot
    val secColors = DeadboltThemeTokens.securityColors

    val hasPasskeys = remember(snapshot.entries) {
        snapshot.entries.any { !it.inRecycleBin && it.category == EntryCategory.PASSKEY }
    }
    val visibleChips = remember(snapshot.recycleBinCount, hasPasskeys) {
        buildList {
            add(VaultFilterChip.ALL)
            add(VaultFilterChip.LOGINS)
            add(VaultFilterChip.CARDS)
            add(VaultFilterChip.NOTES)
            add(VaultFilterChip.IDENTITIES)
            if (hasPasskeys) add(VaultFilterChip.PASSKEYS)
            if (snapshot.recycleBinCount > 0) add(VaultFilterChip.RECYCLE_BIN)
        }
    }
    val customFolders = remember(snapshot.groups) {
        snapshot.groups.filter { !it.isRoot && !it.isRecycleBin }
    }

    Box(modifier = Modifier.fillMaxSize()) {
        Column(modifier = Modifier.fillMaxSize()) {
            // Pill Search Bar
            Surface(
                shape = RoundedCornerShape(28.dp),
                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 10.dp)
                    .defaultMinSize(minHeight = 48.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 16.dp, end = 6.dp, top = 6.dp, bottom = 6.dp)
                ) {
                    Icon(
                        imageVector = DeadboltIcons.Search,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(Modifier.width(10.dp))
                    Box(
                        contentAlignment = Alignment.CenterStart,
                        modifier = Modifier.weight(1f)
                    ) {
                        if (searchQuery.isEmpty()) {
                            Text(
                                text = "Search vault",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        BasicTextField(
                            value = searchQuery,
                            onValueChange = onSearchQueryChange,
                            singleLine = true,
                            textStyle = MaterialTheme.typography.bodyLarge.copy(
                                color = MaterialTheme.colorScheme.onSurface
                            ),
                            cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                    if (searchQuery.isNotEmpty()) {
                        IconButton(onClick = { onSearchQueryChange("") }) {
                            Icon(
                                imageVector = DeadboltIcons.Close,
                                contentDescription = "Clear search",
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    }
                }
            }

            // Filter Chips Row
            LazyRow(
                contentPadding = PaddingValues(horizontal = 16.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                items(visibleChips, key = { it.name }) { chip ->
                    val label = when (chip) {
                        VaultFilterChip.ALL -> "All"
                        VaultFilterChip.LOGINS -> "Logins"
                        VaultFilterChip.CARDS -> "Cards"
                        VaultFilterChip.NOTES -> "Notes"
                        VaultFilterChip.IDENTITIES -> "Identities"
                        VaultFilterChip.PASSKEYS -> "Passkeys"
                        VaultFilterChip.RECYCLE_BIN -> "Trash (${snapshot.recycleBinCount})"
                    }
                    FilterChip(
                        selected = activeFilter == chip,
                        onClick = { onFilterSelected(chip) },
                        label = { Text(label) }
                    )
                }
            }

            if (activeFilter != VaultFilterChip.RECYCLE_BIN) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 16.dp, end = 8.dp, top = 2.dp)
                ) {
                    if (customFolders.isEmpty()) {
                        FilterChip(
                            selected = true,
                            onClick = onOpenFolderManager,
                            leadingIcon = {
                                Icon(
                                    imageVector = DeadboltIcons.Folder,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp)
                                )
                            },
                            label = { Text("All Folders") }
                        )
                        Spacer(Modifier.weight(1f))
                    } else {
                        LazyRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            item(key = "__all_folders__") {
                                FilterChip(
                                    selected = selectedGroupUuid == null,
                                    onClick = { onSelectGroup(null) },
                                    leadingIcon = {
                                        Icon(
                                            imageVector = DeadboltIcons.Folder,
                                            contentDescription = null,
                                            modifier = Modifier.size(16.dp)
                                        )
                                    },
                                    label = { Text("All (${snapshot.entryCount})") }
                                )
                            }
                            items(customFolders, key = { it.uuid.toHexString() }) { folder ->
                                FilterChip(
                                    selected = selectedGroupUuid == folder.uuid,
                                    onClick = { onSelectGroup(folder.uuid) },
                                    label = { Text("${folder.name} (${folder.totalActiveEntryCount})") }
                                )
                            }
                        }
                    }
                    IconButton(onClick = onOpenFolderManager) {
                        Icon(
                            imageVector = DeadboltIcons.CreateNewFolder,
                            contentDescription = "Manage folders",
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(20.dp)
                        )
                    }
                }
            }

            Spacer(Modifier.height(4.dp))

            LazyColumn(
                contentPadding = PaddingValues(
                    start = 16.dp,
                    end = 16.dp,
                    top = 6.dp,
                    bottom = 88.dp
                ),
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.fillMaxSize()
            ) {
                if (activeFilter == VaultFilterChip.RECYCLE_BIN && snapshot.recycleBinCount > 0) {
                    item {
                        Surface(
                            color = secColors.dangerContainer,
                            contentColor = secColors.onDangerContainer,
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                                modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp)
                            ) {
                                Text(
                                    text = "Items in Trash can be restored or purged.",
                                    style = MaterialTheme.typography.bodySmall,
                                    modifier = Modifier.weight(1f)
                                )
                                TextButton(onClick = onRequestEmptyRecycleBin) {
                                    Text(
                                        text = "Empty Trash",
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
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary,
                shape = RoundedCornerShape(18.dp),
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
        BorderStroke(1.5.dp, MaterialTheme.colorScheme.primary)
    } else {
        BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f))
    }

    Card(
        onClick = onClick,
        border = border,
        colors = CardDefaults.cardColors(
            containerColor = if (selected) {
                MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.25f)
            } else {
                MaterialTheme.colorScheme.surfaceContainerLow
            }
        ),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp)
        ) {
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                contentColor = MaterialTheme.colorScheme.primary,
                shape = CircleShape,
                modifier = Modifier.size(40.dp)
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Text(
                        text = DisplayFormatting.extractMonogramInitials(item.title),
                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold)
                    )
                }
            }

            Column(
                verticalArrangement = Arrangement.spacedBy(2.dp),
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
                                text = "2FA",
                                style = MaterialTheme.typography.labelSmall,
                                modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp)
                            )
                        }
                    }
                    if (item.attachmentCount > 0) {
                        Surface(
                            color = MaterialTheme.colorScheme.secondaryContainer,
                            contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                            shape = RoundedCornerShape(6.dp)
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(2.dp),
                                modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp)
                            ) {
                                Icon(
                                    imageVector = DeadboltIcons.AttachFile,
                                    contentDescription = null,
                                    modifier = Modifier.size(11.dp)
                                )
                                Text(
                                    text = "${item.attachmentCount}",
                                    style = MaterialTheme.typography.labelSmall
                                )
                            }
                        }
                    }
                }

                val subtitle = item.username.takeIf { it.isNotBlank() }
                    ?: extractHostPreview(item.url)
                    ?: categoryDisplayLabel(item.category)
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            if (!item.inRecycleBin) {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    if (item.username.isNotBlank()) {
                        Surface(
                            color = MaterialTheme.colorScheme.surfaceContainerHighest,
                            contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            shape = CircleShape,
                            modifier = Modifier.size(40.dp)
                        ) {
                            IconButton(onClick = onCopyUsername) {
                                Icon(
                                    imageVector = DeadboltIcons.Person,
                                    contentDescription = "Copy username",
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                        }
                    }
                    if (item.hasPassword) {
                        Surface(
                            color = MaterialTheme.colorScheme.surfaceContainerHighest,
                            contentColor = MaterialTheme.colorScheme.primary,
                            shape = CircleShape,
                            modifier = Modifier.size(40.dp)
                        ) {
                            IconButton(onClick = onCopyPassword) {
                                Icon(
                                    imageVector = DeadboltIcons.ContentCopy,
                                    contentDescription = "Copy password",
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
private fun VaultEmptyStateCard(
    hasAnyActiveEntries: Boolean,
    activeFilter: VaultFilterChip,
    hasQuery: Boolean,
    onCreateNewEntry: () -> Unit,
    onStartImportBackup: () -> Unit,
    onClearFilters: () -> Unit
) {
    Surface(
        color = MaterialTheme.colorScheme.surfaceContainerLow,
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
                    text = "Add your first login, card, or secure note \u2014 or import and merge an existing encrypted .kdbx backup.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Row(
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Button(
                        onClick = onCreateNewEntry,
                        colors = deadboltPrimaryButtonColors(),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Add First Entry")
                    }
                    OutlinedButton(
                        onClick = onStartImportBackup,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Import .kdbx")
                    }
                }
            } else if (activeFilter == VaultFilterChip.RECYCLE_BIN) {
                Text(
                    text = "Trash is empty",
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
                OutlinedButton(
                    onClick = onClearFilters,
                    shape = RoundedCornerShape(14.dp)
                ) {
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
            Button(
                onClick = onCreateNewEntry,
                colors = deadboltPrimaryButtonColors(),
                shape = RoundedCornerShape(14.dp)
            ) {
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
    EntryCategory.SECURE_NOTE -> "Note"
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
