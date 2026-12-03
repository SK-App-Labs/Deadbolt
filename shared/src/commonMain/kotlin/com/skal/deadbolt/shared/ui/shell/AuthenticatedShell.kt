package com.skal.deadbolt.shared.ui.shell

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
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.dp
import com.skal.deadbolt.core.generator.GeneratedSecret
import com.skal.deadbolt.core.generator.GeneratorPresets
import com.skal.deadbolt.core.platform.clipboard.ClipboardState
import com.skal.deadbolt.core.platform.storage.DocumentExportResult
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import com.skal.deadbolt.shared.session.VaultSessionState
import com.skal.deadbolt.shared.ui.adaptive.WindowWidthClass
import com.skal.deadbolt.shared.ui.components.ClipboardCountdownBanner
import com.skal.deadbolt.shared.ui.components.ColorCodedSecretText
import com.skal.deadbolt.shared.ui.components.ZeroNetworkBadge
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
import com.skal.deadbolt.shared.ui.theme.DeadboltThemeTokens
import com.skal.deadbolt.shared.ui.theme.DeadboltTypography
import kotlinx.coroutines.launch

enum class AuthenticatedTab(val label: String, val icon: ImageVector) {
    VAULT("Vault", DeadboltIcons.Shield),
    GENERATOR("Generator", DeadboltIcons.Key),
    SETTINGS("Settings", DeadboltIcons.Settings)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AuthenticatedShell(
    container: DeadboltAppContainer,
    unlockedState: VaultSessionState.Unlocked,
    clipboardState: ClipboardState,
    widthClass: WindowWidthClass,
    modifier: Modifier = Modifier
) {
    val scope = rememberCoroutineScope()
    var activeTab by rememberSaveable { mutableStateOf(AuthenticatedTab.VAULT) }
    val useNavigationRail = widthClass != WindowWidthClass.COMPACT

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = unlockedState.vaultSnapshot.databaseName,
                            style = MaterialTheme.typography.titleMedium
                        )
                        val pending = unlockedState.backupState.changesSinceLastExport
                        Text(
                            text = if (pending > 0) {
                                "$pending unbacked change${if (pending == 1) "" else "s"}"
                            } else {
                                "Backup up to date"
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                },
                actions = {
                    IconButton(
                        onClick = {
                            scope.launch {
                                container.sessionManager.lockNow()
                            }
                        }
                    ) {
                        Icon(
                            imageVector = DeadboltIcons.Lock,
                            contentDescription = "Lock Vault"
                        )
                    }
                }
            )
        },
        bottomBar = {
            if (!useNavigationRail) {
                NavigationBar {
                    AuthenticatedTab.entries.forEach { tab ->
                        NavigationBarItem(
                            selected = activeTab == tab,
                            onClick = {
                                container.autoLockController.onUserInteraction()
                                activeTab = tab
                            },
                            icon = { Icon(tab.icon, contentDescription = tab.label) },
                            label = { Text(tab.label) }
                        )
                    }
                }
            }
        },
        modifier = modifier.fillMaxSize()
    ) { innerPadding ->
        Row(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            if (useNavigationRail) {
                NavigationRail(modifier = Modifier.fillMaxHeight()) {
                    Spacer(Modifier.height(8.dp))
                    AuthenticatedTab.entries.forEach { tab ->
                        NavigationRailItem(
                            selected = activeTab == tab,
                            onClick = {
                                container.autoLockController.onUserInteraction()
                                activeTab = tab
                            },
                            icon = { Icon(tab.icon, contentDescription = tab.label) },
                            label = { Text(tab.label) }
                        )
                    }
                }
            }

            Column(modifier = Modifier.weight(1f).fillMaxHeight()) {
                Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                    when (activeTab) {
                        AuthenticatedTab.VAULT -> VaultOverviewPane(
                            unlockedState = unlockedState,
                            onCopyPassword = { uuid ->
                                scope.launch { container.sessionManager.copyEntryPassword(uuid) }
                            },
                            onNavigateToBackup = { activeTab = AuthenticatedTab.SETTINGS }
                        )
                        AuthenticatedTab.GENERATOR -> QuickGeneratorPane(
                            container = container
                        )
                        AuthenticatedTab.SETTINGS -> BackupAndSecurityPane(
                            container = container,
                            unlockedState = unlockedState
                        )
                    }
                }

                ClipboardCountdownBanner(
                    clipboardState = clipboardState,
                    onClearNow = { container.secureClipboard.clearNow() },
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp)
                )
            }
        }
    }
}

@Composable
private fun VaultOverviewPane(
    unlockedState: VaultSessionState.Unlocked,
    onCopyPassword: (VaultUuid) -> Unit,
    onNavigateToBackup: () -> Unit,
    modifier: Modifier = Modifier
) {
    val snapshot = unlockedState.vaultSnapshot
    val secColors = DeadboltThemeTokens.securityColors
    val activeEntries = remember(snapshot.entries) {
        snapshot.entries.filterNot { it.inRecycleBin }
    }

    LazyColumn(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
        modifier = modifier.fillMaxSize()
    ) {
        item {
            ZeroNetworkBadge(hardwareTier = unlockedState.hardwareTier)
        }

        if (unlockedState.backupState.changesSinceLastExport > 0) {
            item {
                Surface(
                    color = secColors.warningContainer,
                    contentColor = secColors.onWarningContainer,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp)
                    ) {
                        Text(
                            text = "${unlockedState.backupState.changesSinceLastExport} change(s) not yet exported",
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedButton(onClick = onNavigateToBackup) {
                            Text("Back Up")
                        }
                    }
                }
            }
        }

        item {
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.surface
                ),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.padding(16.dp)
                ) {
                    Text(
                        text = "Vault Overview",
                        style = MaterialTheme.typography.titleMedium
                    )
                    Text(
                        text = "${snapshot.entryCount} entries \u2022 ${snapshot.groupCount} groups \u2022 ${snapshot.recycleBinCount} in Recycle Bin",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    unlockedState.hardwareTier?.let { tier ->
                        Text(
                            text = "Biometric hardware protection: ${tier.name}",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.tertiary
                        )
                    }
                }
            }
        }

        if (activeEntries.isEmpty()) {
            item {
                Surface(
                    color = MaterialTheme.colorScheme.surfaceVariant,
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                        modifier = Modifier.padding(20.dp)
                    ) {
                        Text(
                            text = "Vault Unlocked & Ready",
                            style = MaterialTheme.typography.titleSmall
                        )
                        Text(
                            text = "No entries stored yet. Entry creation, detail reveal, and KDBX merge tools arrive in the next workspace step.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        } else {
            items(activeEntries, key = { it.uuid.toHexString() }) { item ->
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.surface
                    ),
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                        modifier = Modifier.fillMaxWidth().padding(14.dp)
                    ) {
                        Column(
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(
                                text = item.title.ifBlank { "Untitled Entry" },
                                style = MaterialTheme.typography.titleSmall
                            )
                            if (item.username.isNotBlank()) {
                                Text(
                                    text = item.username,
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        IconButton(onClick = { onCopyPassword(item.uuid) }) {
                            Icon(
                                imageVector = DeadboltIcons.ContentCopy,
                                contentDescription = "Copy password"
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun QuickGeneratorPane(
    container: DeadboltAppContainer,
    modifier: Modifier = Modifier
) {
    var currentGenerated by remember {
        mutableStateOf(container.secretGenerator.generatePassword(GeneratorPresets.STANDARD_LOGIN))
    }

    DisposableEffect(Unit) {
        onDispose {
            currentGenerated.close()
        }
    }

    fun replaceGenerated(next: GeneratedSecret) {
        currentGenerated.close()
        currentGenerated = next
        container.autoLockController.onUserInteraction()
    }

    Column(
        verticalArrangement = Arrangement.spacedBy(16.dp),
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
    ) {
        Card(
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.surface
            ),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier.padding(20.dp)
            ) {
                Text(
                    text = "CSPRNG Secret Generator",
                    style = MaterialTheme.typography.titleMedium
                )
                Surface(
                    color = MaterialTheme.colorScheme.surfaceVariant,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    ColorCodedSecretText(
                        secret = currentGenerated.secret,
                        revealed = true,
                        separator = '-',
                        style = DeadboltTypography.secretMonospace,
                        modifier = Modifier.padding(16.dp)
                    )
                }
                Text(
                    text = "${currentGenerated.strengthTier.name.replace('_', ' ')} \u2022 ${currentGenerated.entropyBits.toInt()} bits entropy",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Button(
                        onClick = {
                            container.secureClipboard.copySecret(
                                label = "Generated secret",
                                secret = currentGenerated.secret
                            )
                            container.autoLockController.onUserInteraction()
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Copy (30s Wipe)")
                    }
                    OutlinedButton(
                        onClick = {
                            replaceGenerated(
                                container.secretGenerator.generatePassword(GeneratorPresets.STANDARD_LOGIN)
                            )
                        }
                    ) {
                        Text("Password")
                    }
                    OutlinedButton(
                        onClick = {
                            replaceGenerated(
                                container.secretGenerator.generatePassphrase(GeneratorPresets.MEMORABLE_PASSPHRASE)
                            )
                        }
                    ) {
                        Text("Passphrase")
                    }
                }
            }
        }
    }
}

@Composable
private fun BackupAndSecurityPane(
    container: DeadboltAppContainer,
    unlockedState: VaultSessionState.Unlocked,
    modifier: Modifier = Modifier
) {
    val scope = rememberCoroutineScope()
    var exportFeedback by remember { mutableStateOf<String?>(null) }
    var isExporting by remember { mutableStateOf(false) }

    Column(
        verticalArrangement = Arrangement.spacedBy(16.dp),
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
    ) {
        ZeroNetworkBadge(hardwareTier = unlockedState.hardwareTier)

        Card(
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.surface
            ),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier.padding(20.dp)
            ) {
                Text(
                    text = "Encrypted Backup (.kdbx)",
                    style = MaterialTheme.typography.titleMedium
                )
                val backup = unlockedState.backupState
                Text(
                    text = "Changes since last export: ${backup.changesSinceLastExport}",
                    style = MaterialTheme.typography.bodyMedium
                )
                if (backup.lastExportFileName != null) {
                    Text(
                        text = "Last exported: ${backup.lastExportFileName}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                Button(
                    onClick = {
                        if (isExporting) return@Button
                        isExporting = true
                        exportFeedback = null
                        scope.launch {
                            val res = container.sessionManager.exportBackupViaSaf()
                            isExporting = false
                            exportFeedback = when (res) {
                                is DocumentExportResult.Success ->
                                    "Exported encrypted backup: ${res.displayName} (${res.bytesWritten} bytes)"
                                DocumentExportResult.Cancelled ->
                                    "Export cancelled."
                                is DocumentExportResult.Error ->
                                    res.message
                            }
                        }
                    },
                    enabled = !isExporting,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(
                        imageVector = DeadboltIcons.Backup,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(if (isExporting) "Exporting..." else "Export Encrypted Backup")
                }

                if (exportFeedback != null) {
                    val secColors = DeadboltThemeTokens.securityColors
                    Surface(
                        color = secColors.verifiedContainer,
                        contentColor = secColors.onVerifiedContainer,
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = exportFeedback.orEmpty(),
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(12.dp)
                        )
                    }
                }
            }
        }

        OutlinedButton(
            onClick = {
                scope.launch {
                    container.sessionManager.lockNow()
                }
            },
            modifier = Modifier.fillMaxWidth()
        ) {
            Icon(
                imageVector = DeadboltIcons.Lock,
                contentDescription = null,
                modifier = Modifier.size(18.dp)
            )
            Spacer(Modifier.width(8.dp))
            Text("Lock Vault & Wipe RAM Now")
        }
    }
}
