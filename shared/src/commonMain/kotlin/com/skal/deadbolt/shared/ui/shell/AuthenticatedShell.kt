package com.skal.deadbolt.shared.ui.shell

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.platform.biometrics.BiometricAvailability
import com.skal.deadbolt.core.platform.clipboard.ClipboardState
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import com.skal.deadbolt.shared.session.PendingImportUiState
import com.skal.deadbolt.shared.session.VaultSessionState
import com.skal.deadbolt.shared.ui.adaptive.WindowWidthClass
import com.skal.deadbolt.shared.ui.backup.BackupActionBottomSheet
import com.skal.deadbolt.shared.ui.backup.CsvImportPreviewSheet
import com.skal.deadbolt.shared.ui.backup.RemoteBackupUnlockSheet
import com.skal.deadbolt.shared.ui.backup.VaultDiffMergeScreen
import com.skal.deadbolt.shared.ui.backup.formatMergeSummaryMessage
import com.skal.deadbolt.shared.ui.components.ClipboardCountdownBanner
import com.skal.deadbolt.shared.ui.components.PlatformBackHandler
import com.skal.deadbolt.shared.ui.generator.GeneratorHistoryBottomSheet
import com.skal.deadbolt.shared.ui.generator.GeneratorScreen
import com.skal.deadbolt.shared.ui.health.VaultHealthScreen
import com.skal.deadbolt.shared.ui.settings.ChangeMasterPasswordScreen
import com.skal.deadbolt.shared.ui.settings.SettingsScreen
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
import com.skal.deadbolt.shared.ui.theme.DeadboltMotion
import com.skal.deadbolt.shared.ui.theme.DeadboltThemeTokens
import com.skal.deadbolt.shared.ui.vault.VaultHomeScreen
import com.skal.deadbolt.shared.ui.vault.VaultRoute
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
    var vaultRoute by remember { mutableStateOf<VaultRoute>(VaultRoute.List) }
    var showBackupSheet by remember { mutableStateOf(false) }
    var showGeneratorHistorySheet by remember { mutableStateOf(false) }
    var showChangeMasterPassword by remember { mutableStateOf(false) }
    var showVaultHealth by remember { mutableStateOf(false) }
    var feedbackBannerMessage by remember { mutableStateOf<String?>(null) }
    var pendingGeneratedPassword by remember { mutableStateOf<SecretChars?>(null) }

    val useNavigationRail = widthClass != WindowWidthClass.COMPACT
    val secColors = DeadboltThemeTokens.securityColors

    // Auto-reset vault sub-route if the currently selected entry disappears from the vault.
    LaunchedEffect(unlockedState.vaultSnapshot.entries, vaultRoute) {
        val targetUuid = when (val route = vaultRoute) {
            is VaultRoute.Detail -> route.uuid
            is VaultRoute.Editor -> route.uuid
            VaultRoute.List -> null
        }
        if (targetUuid != null && unlockedState.vaultSnapshot.entries.none { it.uuid == targetUuid }) {
            vaultRoute = VaultRoute.List
        }
    }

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

    val pendingImport = unlockedState.pendingImport
    val isMergeReviewRoute = pendingImport is PendingImportUiState.ReadyToMerge
    val isCompactVaultSubScreen =
        widthClass != WindowWidthClass.EXPANDED &&
            activeTab == AuthenticatedTab.VAULT &&
            vaultRoute !is VaultRoute.List
    val showShellChrome = !showChangeMasterPassword &&
        !showVaultHealth &&
        !isMergeReviewRoute &&
        !isCompactVaultSubScreen

    PlatformBackHandler(
        enabled = !showChangeMasterPassword &&
            !showVaultHealth &&
            !isMergeReviewRoute &&
            ((activeTab == AuthenticatedTab.VAULT && vaultRoute is VaultRoute.Detail) ||
                activeTab != AuthenticatedTab.VAULT)
    ) {
        container.autoLockController.onUserInteraction()
        when {
            activeTab == AuthenticatedTab.VAULT && vaultRoute is VaultRoute.Detail ->
                vaultRoute = VaultRoute.List
            activeTab != AuthenticatedTab.VAULT -> activeTab = AuthenticatedTab.VAULT
        }
    }

    Box(modifier = modifier.fillMaxSize()) {
        when {
            pendingImport is PendingImportUiState.ReadyToMerge -> {
                VaultDiffMergeScreen(
                    container = container,
                    state = pendingImport,
                    onCancel = {
                        scope.launch { container.sessionManager.cancelPendingImport() }
                    },
                    onMerged = { summary ->
                        showMessage(formatMergeSummaryMessage(summary))
                    },
                    onShowMessage = ::showMessage
                )
            }

            showChangeMasterPassword -> {
                val biometricReady = remember(unlockedState.hardwareTier) {
                    container.sessionManager.checkBiometricAvailability() == BiometricAvailability.READY
                }
                ChangeMasterPasswordScreen(
                    container = container,
                    biometricReady = biometricReady,
                    biometricsCurrentlyEnabled = unlockedState.hardwareTier != null,
                    onCancel = { showChangeMasterPassword = false },
                    onSuccess = { changeRes ->
                        showChangeMasterPassword = false
                        val bioNote = changeRes.biometricWarning?.let { " $it" }.orEmpty()
                        showMessage("Master password updated.$bioNote Export a fresh backup & Emergency Kit.")
                    }
                )
            }

            showVaultHealth -> {
                VaultHealthScreen(
                    container = container,
                    unlockedState = unlockedState,
                    onBack = { showVaultHealth = false },
                    onOpenEntry = { uuid ->
                        showVaultHealth = false
                        activeTab = AuthenticatedTab.VAULT
                        vaultRoute = VaultRoute.Detail(uuid)
                    },
                    onShowMessage = ::showMessage
                )
            }

            isCompactVaultSubScreen -> {
                VaultHomeScreen(
                    container = container,
                    unlockedState = unlockedState,
                    widthClass = widthClass,
                    vaultRoute = vaultRoute,
                    onNavigate = { vaultRoute = it },
                    pendingGeneratedPassword = pendingGeneratedPassword,
                    onConsumePendingGeneratedPassword = {
                        pendingGeneratedPassword?.close()
                        pendingGeneratedPassword = null
                    },
                    onStartImportBackup = {
                        scope.launch {
                            container.sessionManager.pickBackupForImportViaSaf()
                                .onFailure { err -> showMessage(err.message ?: "Import cancelled.") }
                        }
                    },
                    onShowMessage = ::showMessage
                )
            }

            else -> {
                Scaffold(
                    topBar = {
                        TopAppBar(
                            title = {
                                Text(
                                    text = when (activeTab) {
                                        AuthenticatedTab.VAULT -> unlockedState.vaultSnapshot.databaseName
                                        AuthenticatedTab.GENERATOR -> "Generator"
                                        AuthenticatedTab.SETTINGS -> "Settings"
                                    },
                                    style = MaterialTheme.typography.titleMedium,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            },
                            actions = {
                                when (activeTab) {
                                    AuthenticatedTab.VAULT -> {
                                        IconButton(
                                            onClick = {
                                                container.autoLockController.onUserInteraction()
                                                showVaultHealth = true
                                            }
                                        ) {
                                            Icon(
                                                imageVector = DeadboltIcons.HealthCheck,
                                                contentDescription = "Vault Health Audit"
                                            )
                                        }

                                        val unbacked = unlockedState.backupState.changesSinceLastExport
                                        IconButton(
                                            onClick = {
                                                container.autoLockController.onUserInteraction()
                                                showBackupSheet = true
                                            }
                                        ) {
                                            if (unbacked > 0) {
                                                BadgedBox(
                                                    badge = {
                                                        Badge(
                                                            containerColor = secColors.warningAccent,
                                                            contentColor = Color.Black
                                                        ) {
                                                            Text(if (unbacked > 99) "99+" else "$unbacked")
                                                        }
                                                    }
                                                ) {
                                                    Icon(
                                                        imageVector = DeadboltIcons.Backup,
                                                        contentDescription = "Backup Vault"
                                                    )
                                                }
                                            } else {
                                                Icon(
                                                    imageVector = DeadboltIcons.Backup,
                                                    contentDescription = "Backup Vault"
                                                )
                                            }
                                        }
                                    }

                                    AuthenticatedTab.GENERATOR -> {
                                        val historyCount = unlockedState.generatorHistory.size
                                        IconButton(
                                            onClick = {
                                                container.autoLockController.onUserInteraction()
                                                showGeneratorHistorySheet = true
                                            }
                                        ) {
                                            if (historyCount > 0) {
                                                BadgedBox(
                                                    badge = {
                                                        Badge {
                                                            Text(if (historyCount > 99) "99+" else "$historyCount")
                                                        }
                                                    }
                                                ) {
                                                    Icon(
                                                        imageVector = DeadboltIcons.History,
                                                        contentDescription = "Generator History"
                                                    )
                                                }
                                            } else {
                                                Icon(
                                                    imageVector = DeadboltIcons.History,
                                                    contentDescription = "Generator History"
                                                )
                                            }
                                        }
                                    }

                                    AuthenticatedTab.SETTINGS -> Unit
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
                    modifier = Modifier.fillMaxSize()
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

                        Box(modifier = Modifier.weight(1f).fillMaxHeight()) {
                            when (activeTab) {
                                AuthenticatedTab.VAULT -> VaultHomeScreen(
                                    container = container,
                                    unlockedState = unlockedState,
                                    widthClass = widthClass,
                                    vaultRoute = vaultRoute,
                                    onNavigate = { vaultRoute = it },
                                    pendingGeneratedPassword = pendingGeneratedPassword,
                                    onConsumePendingGeneratedPassword = {
                                        pendingGeneratedPassword?.close()
                                        pendingGeneratedPassword = null
                                    },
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
                                    onCopyAndSaveAsNewEntry = { secretCopy ->
                                        pendingGeneratedPassword?.close()
                                        pendingGeneratedPassword = secretCopy
                                        vaultRoute = VaultRoute.Editor(uuid = null)
                                        activeTab = AuthenticatedTab.VAULT
                                    },
                                    onShowMessage = ::showMessage
                                )

                                AuthenticatedTab.SETTINGS -> SettingsScreen(
                                    container = container,
                                    unlockedState = unlockedState,
                                    onOpenChangeMasterPassword = { showChangeMasterPassword = true },
                                    onOpenVaultHealth = { showVaultHealth = true },
                                    onShowMessage = ::showMessage
                                )
                            }
                        }
                    }
                }
            }
        }

        // Global Bottom Overlay: Feedback Toast + Clipboard Countdown Banner across all routes
        Column(
            verticalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .fillMaxWidth()
                .navigationBarsPadding()
                .imePadding()
                .padding(
                    start = 16.dp,
                    end = 16.dp,
                    bottom = if (showShellChrome && !useNavigationRail) 88.dp else 12.dp
                )
        ) {
            AnimatedVisibility(
                visible = feedbackBannerMessage != null,
                enter = fadeIn(DeadboltMotion.standardSpec()),
                exit = fadeOut(DeadboltMotion.standardSpec())
            ) {
                Surface(
                    color = MaterialTheme.colorScheme.secondaryContainer,
                    contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                    shape = RoundedCornerShape(12.dp),
                    shadowElevation = 4.dp,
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
                onClearNow = { container.secureClipboard.clearNow() }
            )
        }
    }

    if (showBackupSheet) {
        BackupActionBottomSheet(
            container = container,
            unlockedState = unlockedState,
            onDismiss = { showBackupSheet = false },
            onShowMessage = ::showMessage
        )
    }

    if (showGeneratorHistorySheet) {
        GeneratorHistoryBottomSheet(
            container = container,
            historyItems = unlockedState.generatorHistory,
            onDismiss = { showGeneratorHistorySheet = false },
            onShowMessage = ::showMessage
        )
    }

    if (pendingImport is PendingImportUiState.AwaitingCredentials) {
        RemoteBackupUnlockSheet(
            container = container,
            state = pendingImport,
            onCancel = {
                scope.launch { container.sessionManager.cancelPendingImport() }
            }
        )
    }

    unlockedState.pendingCsvImport?.let { csvPreview ->
        CsvImportPreviewSheet(
            container = container,
            unlockedState = unlockedState,
            preview = csvPreview,
            onShowMessage = ::showMessage
        )
    }
}
