package com.skal.deadbolt.shared.ui.shell

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.platform.clipboard.ClipboardState
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import com.skal.deadbolt.shared.session.VaultSessionState
import com.skal.deadbolt.shared.ui.adaptive.WindowWidthClass
import com.skal.deadbolt.shared.ui.backup.BackupActionDialog
import com.skal.deadbolt.shared.ui.backup.PendingImportMergeHost
import com.skal.deadbolt.shared.ui.components.ClipboardCountdownBanner
import com.skal.deadbolt.shared.ui.generator.GeneratorScreen
import com.skal.deadbolt.shared.ui.settings.SettingsScreen
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
import com.skal.deadbolt.shared.ui.theme.DeadboltMotion
import com.skal.deadbolt.shared.ui.theme.DeadboltThemeTokens
import com.skal.deadbolt.shared.ui.vault.VaultHomeScreen
import kotlinx.coroutines.delay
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
    var showBackupDialog by remember { mutableStateOf(false) }
    var feedbackBannerMessage by remember { mutableStateOf<String?>(null) }
    var pendingGeneratedPassword by remember { mutableStateOf<SecretChars?>(null) }

    val useNavigationRail = widthClass != WindowWidthClass.COMPACT
    val secColors = DeadboltThemeTokens.securityColors

    // Auto-dismiss transient feedback banner after 4 seconds.
    LaunchedEffect(feedbackBannerMessage) {
        if (feedbackBannerMessage != null) {
            delay(4_000L)
            feedbackBannerMessage = null
        }
    }

    // CRITICAL MEMORY HYGIENE: Zero any unconsumed generator handoff buffer when shell disposes (e.g., on lock).
    DisposableEffect(Unit) {
        onDispose {
            pendingGeneratedPassword?.close()
            pendingGeneratedPassword = null
        }
    }

    fun showMessage(msg: String) {
        feedbackBannerMessage = msg
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = unlockedState.vaultSnapshot.databaseName,
                        style = MaterialTheme.typography.titleMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                },
                actions = {
                    val unbacked = unlockedState.backupState.changesSinceLastExport
                    Surface(
                        color = if (unbacked > 0) secColors.warningContainer else secColors.verifiedContainer,
                        contentColor = if (unbacked > 0) secColors.onWarningContainer else secColors.onVerifiedContainer,
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier
                            .padding(end = 6.dp)
                            .clickable {
                                container.autoLockController.onUserInteraction()
                                showBackupDialog = true
                            }
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
                        ) {
                            Icon(
                                imageVector = if (unbacked > 0) DeadboltIcons.Warning else DeadboltIcons.Check,
                                contentDescription = null,
                                modifier = Modifier.size(14.dp)
                            )
                            Spacer(Modifier.width(5.dp))
                            Text(
                                text = if (unbacked > 0) "$unbacked unsaved" else "Backed up",
                                style = MaterialTheme.typography.labelSmall
                            )
                        }
                    }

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
                        AuthenticatedTab.VAULT -> VaultHomeScreen(
                            container = container,
                            unlockedState = unlockedState,
                            widthClass = widthClass,
                            pendingGeneratedPassword = pendingGeneratedPassword,
                            onConsumePendingGeneratedPassword = {
                                pendingGeneratedPassword?.close()
                                pendingGeneratedPassword = null
                            },
                            onOpenBackupDialog = { showBackupDialog = true },
                            onStartImportBackup = {
                                scope.launch {
                                    container.sessionManager.pickBackupForImportViaSaf()
                                        .onFailure { err -> showMessage(err.message ?: "Import cancelled.") }
                                }
                            },
                            onShowMessage = ::showMessage
                        )

                        AuthenticatedTab.GENERATOR -> GeneratorScreen(
                            container = container,
                            unlockedState = unlockedState,
                            onCopyAndSaveAsNewEntry = { secretCopy ->
                                pendingGeneratedPassword?.close()
                                pendingGeneratedPassword = secretCopy
                                activeTab = AuthenticatedTab.VAULT
                            },
                            onShowMessage = ::showMessage
                        )

                        AuthenticatedTab.SETTINGS -> SettingsScreen(
                            container = container,
                            unlockedState = unlockedState,
                            onShowMessage = ::showMessage
                        )
                    }
                }

                AnimatedVisibility(
                    visible = feedbackBannerMessage != null,
                    enter = fadeIn(DeadboltMotion.standardSpec()),
                    exit = fadeOut(DeadboltMotion.standardSpec()),
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)
                ) {
                    Surface(
                        color = MaterialTheme.colorScheme.secondaryContainer,
                        contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp)
                        ) {
                            Text(
                                text = feedbackBannerMessage.orEmpty(),
                                style = MaterialTheme.typography.bodySmall,
                                modifier = Modifier.weight(1f)
                            )
                            IconButton(
                                onClick = { feedbackBannerMessage = null },
                                modifier = Modifier.size(24.dp)
                            ) {
                                Icon(
                                    imageVector = DeadboltIcons.Close,
                                    contentDescription = "Dismiss",
                                    modifier = Modifier.size(16.dp)
                                )
                            }
                        }
                    }
                }

                ClipboardCountdownBanner(
                    clipboardState = clipboardState,
                    onClearNow = { container.secureClipboard.clearNow() },
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)
                )
            }
        }
    }

    if (showBackupDialog) {
        BackupActionDialog(
            container = container,
            unlockedState = unlockedState,
            onDismiss = { showBackupDialog = false },
            onShowMessage = ::showMessage
        )
    }

    PendingImportMergeHost(
        container = container,
        pendingImport = unlockedState.pendingImport,
        onShowMessage = ::showMessage
    )
}
