package com.skal.deadbolt.shared.ui.vault

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.skal.deadbolt.core.platform.storage.DocumentExportResult
import com.skal.deadbolt.core.vault.model.EntryCategory
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import com.skal.deadbolt.shared.session.EntryDetailMetadata
import com.skal.deadbolt.shared.session.EntrySecretBundle
import com.skal.deadbolt.shared.session.LiveTotpSnapshot
import com.skal.deadbolt.shared.session.TotpConfigStatus
import com.skal.deadbolt.shared.session.VaultSessionState
import com.skal.deadbolt.shared.ui.components.ColorCodedSecretText
import com.skal.deadbolt.shared.ui.components.DisplayFormatting
import com.skal.deadbolt.shared.ui.components.PasswordStrengthPill
import com.skal.deadbolt.shared.ui.components.SecureDialog
import com.skal.deadbolt.shared.ui.components.formatLocalBackupTimestamp
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
import com.skal.deadbolt.shared.ui.theme.DeadboltThemeTokens
import com.skal.deadbolt.shared.ui.theme.DeadboltTypography
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

@OptIn(ExperimentalLayoutApi::class, ExperimentalMaterial3Api::class)
@Composable
fun EntryDetailScreen(
    container: DeadboltAppContainer,
    unlockedState: VaultSessionState.Unlocked,
    entryUuid: VaultUuid,
    showBackButton: Boolean,
    onBack: () -> Unit,
    onEdit: () -> Unit,
    onDeletedOrMoved: (String) -> Unit,
    onShowMessage: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val scope = rememberCoroutineScope()

    var metadata by remember(entryUuid) { mutableStateOf<EntryDetailMetadata?>(null) }
    var secretBundle by remember(entryUuid) { mutableStateOf<EntrySecretBundle?>(null) }
    var isLoading by remember(entryUuid) { mutableStateOf(true) }
    var isDisposed by remember(entryUuid) { mutableStateOf(false) }

    var passwordRevealed by remember(entryUuid) { mutableStateOf(false) }
    var liveTotp by remember(entryUuid) { mutableStateOf<LiveTotpSnapshot?>(null) }
    val revealedCustomFields = remember(entryUuid) { mutableStateMapOf<String, Boolean>() }
    val revealedHistoryIndices = remember(entryUuid) { mutableStateMapOf<Int, Boolean>() }
    var historyExpanded by remember(entryUuid) { mutableStateOf(false) }

    var showOverflowMenu by remember(entryUuid) { mutableStateOf(false) }
    var showDeleteConfirm by remember(entryUuid) { mutableStateOf(false) }
    var pendingRestoreHistoryIndex by remember(entryUuid) { mutableStateOf<Int?>(null) }
    var showMoveToFolderSheet by remember(entryUuid) { mutableStateOf(false) }
    var pendingRemoveAttachment by remember(entryUuid) { mutableStateOf<String?>(null) }
    var isAttachmentBusy by remember(entryUuid) { mutableStateOf(false) }

    LaunchedEffect(entryUuid, unlockedState.vaultRevision) {
        isLoading = true
        val meta = container.sessionManager.readEntryDetail(entryUuid)
        val bundle = container.sessionManager.readEntrySecrets(entryUuid)
        if (!isActive || isDisposed) {
            bundle?.close()
            return@LaunchedEffect
        }
        secretBundle?.close()
        metadata = meta
        secretBundle = bundle
        passwordRevealed = false
        revealedCustomFields.clear()
        revealedHistoryIndices.clear()
        isLoading = false
    }

    LaunchedEffect(entryUuid, unlockedState.vaultRevision, metadata?.hasOtp, metadata?.totpMetadata?.status) {
        if (metadata?.hasOtp != true || metadata?.totpMetadata?.status != TotpConfigStatus.VALID) {
            liveTotp?.close()
            liveTotp = null
            return@LaunchedEffect
        }
        while (isActive && !isDisposed) {
            val next = container.sessionManager.generateEntryTotpCode(entryUuid)
            if (!isActive || isDisposed) {
                next?.close()
                break
            }
            liveTotp?.close()
            liveTotp = next
            delay(500L)
        }
    }

    // CRITICAL MEMORY HYGIENE: Zeroize every decrypted SecretChars copy immediately on leave.
    DisposableEffect(entryUuid) {
        onDispose {
            isDisposed = true
            secretBundle?.close()
            secretBundle = null
            liveTotp?.close()
            liveTotp = null
        }
    }

    val detail = metadata
    val secrets = secretBundle

    Scaffold(
        topBar = {
            TopAppBar(
                navigationIcon = {
                    if (showBackButton) {
                        IconButton(onClick = onBack) {
                            Icon(DeadboltIcons.ArrowBack, contentDescription = "Back")
                        }
                    }
                },
                title = {
                    if (detail != null) {
                        Column {
                            Text(
                                text = detail.title.ifBlank { "Untitled Entry" },
                                style = MaterialTheme.typography.titleMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            val subtitle = if (!detail.inRecycleBin && detail.groupPath.isNotBlank()) {
                                "${categoryDisplayLabel(detail.category)} \u2022 ${detail.groupPath}"
                            } else {
                                categoryDisplayLabel(detail.category)
                            }
                            Text(
                                text = subtitle,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                },
                actions = {
                    if (detail != null) {
                        if (!detail.inRecycleBin) {
                            TextButton(onClick = onEdit) {
                                Text("Edit")
                            }
                        }
                        Box {
                            IconButton(onClick = { showOverflowMenu = true }) {
                                Icon(DeadboltIcons.MoreVert, contentDescription = "Entry actions")
                            }
                            DropdownMenu(
                                expanded = showOverflowMenu,
                                onDismissRequest = { showOverflowMenu = false }
                            ) {
                                if (detail.inRecycleBin) {
                                    DropdownMenuItem(
                                        text = { Text("Restore to Vault") },
                                        leadingIcon = {
                                            Icon(DeadboltIcons.Restore, contentDescription = null, modifier = Modifier.size(18.dp))
                                        },
                                        onClick = {
                                            showOverflowMenu = false
                                            scope.launch {
                                                container.sessionManager.restoreEntryFromRecycleBin(detail.uuid)
                                                    .onSuccess { onDeletedOrMoved("Entry restored to Vault.") }
                                                    .onFailure { onShowMessage(it.message ?: "Restore failed.") }
                                            }
                                        }
                                    )
                                    DropdownMenuItem(
                                        text = {
                                            Text(
                                                "Delete Permanently",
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
                                            showOverflowMenu = false
                                            showDeleteConfirm = true
                                        }
                                    )
                                } else {
                                    DropdownMenuItem(
                                        text = { Text("Move to Folder") },
                                        leadingIcon = {
                                            Icon(DeadboltIcons.DriveFileMove, contentDescription = null, modifier = Modifier.size(18.dp))
                                        },
                                        onClick = {
                                            showOverflowMenu = false
                                            showMoveToFolderSheet = true
                                        }
                                    )
                                    DropdownMenuItem(
                                        text = { Text("Attach File") },
                                        leadingIcon = {
                                            Icon(DeadboltIcons.AttachFile, contentDescription = null, modifier = Modifier.size(18.dp))
                                        },
                                        enabled = !isAttachmentBusy,
                                        onClick = {
                                            showOverflowMenu = false
                                            isAttachmentBusy = true
                                            scope.launch {
                                                try {
                                                    container.sessionManager.attachFileToEntryViaPicker(detail.uuid)
                                                        .onSuccess { fileName -> onShowMessage("Attached \"$fileName\".") }
                                                        .onFailure { err ->
                                                            if (err.message != "Attachment cancelled.") {
                                                                onShowMessage(err.message ?: "Failed to attach file.")
                                                            }
                                                        }
                                                } finally {
                                                    isAttachmentBusy = false
                                                }
                                            }
                                        }
                                    )
                                    DropdownMenuItem(
                                        text = {
                                            Text(
                                                "Move to Trash",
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
                                            showOverflowMenu = false
                                            showDeleteConfirm = true
                                        }
                                    )
                                }
                            }
                        }
                    }
                }
            )
        },
        modifier = modifier.fillMaxSize()
    ) { innerPadding ->
        if (isLoading) {
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier.fillMaxSize().padding(innerPadding)
            ) {
                CircularProgressIndicator()
            }
            return@Scaffold
        }

        if (detail == null || secrets == null) {
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier.fillMaxSize().padding(innerPadding).padding(24.dp)
            ) {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text("Entry no longer available.", style = MaterialTheme.typography.titleMedium)
                    OutlinedButton(onClick = onBack, shape = RoundedCornerShape(14.dp)) {
                        Text("Back to Vault")
                    }
                }
            }
            return@Scaffold
        }

        val secColors = DeadboltThemeTokens.securityColors

        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            if (detail.inRecycleBin) {
                Surface(
                    color = secColors.warningContainer,
                    contentColor = secColors.onWarningContainer,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                        modifier = Modifier.padding(14.dp)
                    ) {
                        Text(
                            text = "This entry is in Trash.",
                            style = MaterialTheme.typography.titleSmall
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            Button(
                                onClick = {
                                    scope.launch {
                                        container.sessionManager.restoreEntryFromRecycleBin(detail.uuid)
                                            .onSuccess { onDeletedOrMoved("Entry restored to Vault.") }
                                            .onFailure { onShowMessage(it.message ?: "Restore failed.") }
                                    }
                                },
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Icon(DeadboltIcons.Restore, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Restore")
                            }
                            OutlinedButton(
                                onClick = { showDeleteConfirm = true },
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Icon(DeadboltIcons.Delete, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Delete Forever")
                            }
                        }
                    }
                }
            }

            val primaryIdentityLabel = when (detail.category) {
                EntryCategory.CARD -> "Cardholder or Number"
                EntryCategory.IDENTITY -> "Email or ID Number"
                else -> "Username / Email"
            }
            val secretFieldLabel = when (detail.category) {
                EntryCategory.CARD -> "CVV / PIN"
                EntryCategory.IDENTITY -> "Personal Code / PIN"
                else -> "Password"
            }
            val urlFieldLabel = when (detail.category) {
                EntryCategory.CARD -> "Issuer Website"
                else -> "Website / App URL"
            }
            val showPasswordSection = detail.category != EntryCategory.SECURE_NOTE || detail.hasPassword
            val showStrengthPill = detail.hasPassword &&
                (detail.category == null || detail.category == EntryCategory.LOGIN || detail.category == EntryCategory.PASSKEY)
            val showPrimaryCard = detail.username.isNotBlank() || showPasswordSection ||
                detail.hasOtp || detail.url.isNotBlank()

            // Primary Credentials Card
            if (showPrimaryCard) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        verticalArrangement = Arrangement.spacedBy(14.dp),
                        modifier = Modifier.padding(16.dp)
                    ) {
                        var hasAboveSection = false

                        if (detail.username.isNotBlank()) {
                            hasAboveSection = true
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = primaryIdentityLabel,
                                        style = MaterialTheme.typography.labelMedium,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    Spacer(Modifier.height(2.dp))
                                    Text(
                                        text = detail.username,
                                        style = MaterialTheme.typography.bodyLarge
                                    )
                                }
                                IconButton(
                                    onClick = {
                                        scope.launch { container.sessionManager.copyEntryUsername(detail.uuid) }
                                    }
                                ) {
                                    Icon(DeadboltIcons.ContentCopy, contentDescription = "Copy $primaryIdentityLabel")
                                }
                            }
                        }

                        if (showPasswordSection) {
                            if (hasAboveSection) {
                                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            }
                            hasAboveSection = true
                            // Password / Secret Row
                            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text(
                                        text = secretFieldLabel,
                                        style = MaterialTheme.typography.labelMedium,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    if (showStrengthPill) {
                                        PasswordStrengthPill(
                                            report = secrets.passwordStrength,
                                            expandable = true
                                        )
                                    }
                                }

                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Box(modifier = Modifier.weight(1f)) {
                                        if (detail.hasPassword) {
                                            ColorCodedSecretText(
                                                secret = secrets.password,
                                                revealed = passwordRevealed,
                                                style = DeadboltTypography.secretMonospace
                                            )
                                        } else {
                                            Text(
                                                text = "(Not set)",
                                                style = MaterialTheme.typography.bodyMedium,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                    }
                                    if (detail.hasPassword) {
                                        IconButton(
                                            onClick = {
                                                container.autoLockController.onUserInteraction()
                                                passwordRevealed = !passwordRevealed
                                            }
                                        ) {
                                            Icon(
                                                imageVector = if (passwordRevealed) {
                                                    DeadboltIcons.VisibilityOff
                                                } else {
                                                    DeadboltIcons.Visibility
                                                },
                                                contentDescription = if (passwordRevealed) "Hide $secretFieldLabel" else "Reveal $secretFieldLabel"
                                            )
                                        }
                                        IconButton(
                                            onClick = {
                                                scope.launch { container.sessionManager.copyEntryPassword(detail.uuid) }
                                            }
                                        ) {
                                            Icon(DeadboltIcons.ContentCopy, contentDescription = "Copy $secretFieldLabel")
                                        }
                                    }
                                }
                            }
                        }

                        if (detail.hasOtp) {
                            if (hasAboveSection) {
                                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            }
                            hasAboveSection = true
                            val totpMeta = detail.totpMetadata
                            val activeCode = liveTotp
                            val securityColors = DeadboltThemeTokens.securityColors

                            if (totpMeta?.status == TotpConfigStatus.VALID && activeCode != null && !activeCode.code.isDestroyed) {
                                val isExpiringSoon = activeCode.remainingSeconds <= 5
                                val ringProgress = (activeCode.remainingSeconds.toFloat() / activeCode.periodSeconds.toFloat())
                                    .coerceIn(0f, 1f)
                                val accentColor = if (isExpiringSoon) {
                                    securityColors.warningAccent
                                } else {
                                    MaterialTheme.colorScheme.primary
                                }

                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable {
                                            scope.launch {
                                                if (container.sessionManager.copyEntryOtp(detail.uuid)) {
                                                    onShowMessage("2FA code copied.")
                                                }
                                            }
                                        }
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = "Two-Factor Code (2FA)",
                                            style = MaterialTheme.typography.labelMedium,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                        Spacer(Modifier.height(4.dp))
                                        FormattedTotpCodeText(
                                            snapshot = activeCode,
                                            color = if (isExpiringSoon) accentColor else MaterialTheme.colorScheme.onSurface
                                        )
                                    }

                                    Box(
                                        contentAlignment = Alignment.Center,
                                        modifier = Modifier.size(36.dp)
                                    ) {
                                        CircularProgressIndicator(
                                            progress = { ringProgress },
                                            strokeWidth = 3.dp,
                                            color = accentColor,
                                            trackColor = MaterialTheme.colorScheme.surfaceContainerHighest,
                                            modifier = Modifier.size(36.dp)
                                        )
                                        Text(
                                            text = "${activeCode.remainingSeconds}",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = accentColor
                                        )
                                    }

                                    Spacer(Modifier.width(4.dp))

                                    IconButton(
                                        onClick = {
                                            scope.launch {
                                                if (container.sessionManager.copyEntryOtp(detail.uuid)) {
                                                    onShowMessage("2FA code copied.")
                                                }
                                            }
                                        }
                                    ) {
                                        Icon(DeadboltIcons.ContentCopy, contentDescription = "Copy 2FA code")
                                    }
                                }
                            } else {
                                Column(modifier = Modifier.fillMaxWidth()) {
                                    Text(
                                        text = "Two-Factor Code (2FA)",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    Spacer(Modifier.height(4.dp))
                                    Text(
                                        text = totpMeta?.errorReason ?: "Invalid 2FA setup key — edit entry to update.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.error
                                    )
                                }
                            }
                        }

                        if (detail.url.isNotBlank()) {
                            if (hasAboveSection) {
                                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            }
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = urlFieldLabel,
                                        style = MaterialTheme.typography.labelMedium,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    Spacer(Modifier.height(2.dp))
                                    Text(
                                        text = detail.url,
                                        style = MaterialTheme.typography.bodyMedium
                                    )
                                }
                                IconButton(
                                    onClick = {
                                        container.secureClipboard.copyPlainText(
                                            label = "${detail.title.ifBlank { "Entry" }} URL",
                                            text = detail.url
                                        )
                                        container.autoLockController.onUserInteraction()
                                    }
                                ) {
                                    Icon(DeadboltIcons.ContentCopy, contentDescription = "Copy URL")
                                }
                            }
                        }
                    }
                }
            }

            // Custom Fields Card
            if (detail.customFields.isNotEmpty()) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                        modifier = Modifier.padding(16.dp)
                    ) {
                        Text(
                            text = "Custom Fields",
                            style = MaterialTheme.typography.titleMedium
                        )
                        detail.customFields.forEachIndexed { idx, field ->
                            if (idx > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = field.name,
                                        style = MaterialTheme.typography.labelMedium,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    Spacer(Modifier.height(4.dp))
                                    if (field.isProtected) {
                                        val protectedSecret = secrets.protectedCustomFields[field.name]
                                        if (protectedSecret != null) {
                                            ColorCodedSecretText(
                                                secret = protectedSecret,
                                                revealed = revealedCustomFields[field.name] == true,
                                                style = DeadboltTypography.secretMonospace
                                            )
                                        }
                                    } else {
                                        Text(
                                            text = field.plainValue.orEmpty(),
                                            style = MaterialTheme.typography.bodyMedium
                                        )
                                    }
                                }
                                if (field.isProtected) {
                                    val isShown = revealedCustomFields[field.name] == true
                                    IconButton(
                                        onClick = {
                                            container.autoLockController.onUserInteraction()
                                            revealedCustomFields[field.name] = !isShown
                                        }
                                    ) {
                                        Icon(
                                            imageVector = if (isShown) DeadboltIcons.VisibilityOff else DeadboltIcons.Visibility,
                                            contentDescription = "Toggle custom field visibility"
                                        )
                                    }
                                }
                                IconButton(
                                    onClick = {
                                        scope.launch {
                                            container.sessionManager.copyProtectedCustomField(detail.uuid, field.name)
                                        }
                                    }
                                ) {
                                    Icon(DeadboltIcons.ContentCopy, contentDescription = "Copy ${field.name}")
                                }
                            }
                        }
                    }
                }
            }

            // Notes & Tags Card
            if (detail.notes.isNotBlank() || detail.tags.isNotEmpty()) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                        modifier = Modifier.padding(16.dp)
                    ) {
                        if (detail.notes.isNotBlank()) {
                            Text(
                                text = "Notes",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text(
                                text = detail.notes,
                                style = MaterialTheme.typography.bodyMedium
                            )
                        }
                        if (detail.tags.isNotEmpty()) {
                            if (detail.notes.isNotBlank()) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            Text(
                                text = "Tags",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                detail.tags.forEach { tag ->
                                    Surface(
                                        color = MaterialTheme.colorScheme.secondaryContainer,
                                        contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                                        shape = RoundedCornerShape(8.dp)
                                    ) {
                                        Text(
                                            text = "#$tag",
                                            style = MaterialTheme.typography.labelMedium,
                                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Binary File Attachments Card
            if (detail.attachments.isNotEmpty() || !detail.inRecycleBin) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                        modifier = Modifier.padding(16.dp)
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Icon(
                                    imageVector = DeadboltIcons.AttachFile,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(20.dp)
                                )
                                Text(
                                    text = if (detail.attachments.isEmpty()) {
                                        "Attachments"
                                    } else {
                                        "Attachments (${detail.attachments.size})"
                                    },
                                    style = MaterialTheme.typography.titleMedium
                                )
                            }
                            if (!detail.inRecycleBin) {
                                TextButton(
                                    enabled = !isAttachmentBusy,
                                    onClick = {
                                        isAttachmentBusy = true
                                        scope.launch {
                                            try {
                                                container.sessionManager.attachFileToEntryViaPicker(detail.uuid)
                                                    .onSuccess { fileName -> onShowMessage("Attached \"$fileName\".") }
                                                    .onFailure { err ->
                                                        if (err.message != "Attachment cancelled.") {
                                                            onShowMessage(err.message ?: "Failed to attach file.")
                                                        }
                                                    }
                                            } finally {
                                                isAttachmentBusy = false
                                            }
                                        }
                                    }
                                ) {
                                    Text(if (isAttachmentBusy) "Working..." else "+ Attach")
                                }
                            }
                        }

                        if (detail.attachments.isEmpty()) {
                            Text(
                                text = "Attach encrypted keys, certificates, or documents (up to 10 MiB per file).",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        } else {
                            detail.attachments.forEachIndexed { idx, att ->
                                if (idx > 0) {
                                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                                }
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = att.fileName,
                                            style = MaterialTheme.typography.bodyMedium,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        Text(
                                            text = DisplayFormatting.formatByteSize(att.sizeBytes),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                    TextButton(
                                        enabled = !isAttachmentBusy,
                                        onClick = {
                                            isAttachmentBusy = true
                                            scope.launch {
                                                try {
                                                    when (
                                                        val exportRes = container.sessionManager.exportEntryAttachmentViaPicker(
                                                            entryUuid = detail.uuid,
                                                            fileName = att.fileName
                                                        )
                                                    ) {
                                                        is DocumentExportResult.Success ->
                                                            onShowMessage("Saved \"${exportRes.displayName}\".")
                                                        DocumentExportResult.Cancelled -> Unit
                                                        is DocumentExportResult.Error ->
                                                            onShowMessage(exportRes.message)
                                                    }
                                                } finally {
                                                    isAttachmentBusy = false
                                                }
                                            }
                                        }
                                    ) {
                                        Text("Save")
                                    }
                                    if (!detail.inRecycleBin) {
                                        IconButton(
                                            enabled = !isAttachmentBusy,
                                            onClick = { pendingRemoveAttachment = att.fileName }
                                        ) {
                                            Icon(
                                                imageVector = DeadboltIcons.Delete,
                                                contentDescription = "Remove ${att.fileName}",
                                                tint = MaterialTheme.colorScheme.error,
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

            // Collapsible Password History Accordion (omitted completely when empty)
            if (detail.history.isNotEmpty()) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    container.autoLockController.onUserInteraction()
                                    historyExpanded = !historyExpanded
                                }
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Icon(
                                    imageVector = DeadboltIcons.History,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(20.dp)
                                )
                                Text(
                                    text = "Password History (${detail.history.size})",
                                    style = MaterialTheme.typography.titleSmall
                                )
                            }
                            Icon(
                                imageVector = if (historyExpanded) DeadboltIcons.ExpandLess else DeadboltIcons.ChevronDown,
                                contentDescription = if (historyExpanded) "Collapse history" else "Expand history"
                            )
                        }

                        if (historyExpanded) {
                            Spacer(Modifier.height(10.dp))
                            detail.history.asReversed().forEachIndexed { displayIdx, snap ->
                                if (displayIdx > 0) {
                                    HorizontalDivider(
                                        color = MaterialTheme.colorScheme.outlineVariant,
                                        modifier = Modifier.padding(vertical = 8.dp)
                                    )
                                }
                                val histPassword = secrets.historyPasswords[snap.index]
                                val isRevealed = revealedHistoryIndices[snap.index] == true
                                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(
                                        text = formatLocalBackupTimestamp(snap.modifiedEpochSeconds),
                                        style = MaterialTheme.typography.labelMedium,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    Text(
                                        text = "${snap.title.ifBlank { "Untitled" }} \u2022 ${snap.username.ifBlank { "No username" }}",
                                        style = MaterialTheme.typography.bodySmall
                                    )
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Box(modifier = Modifier.weight(1f)) {
                                            if (histPassword != null && snap.hasPassword) {
                                                ColorCodedSecretText(
                                                    secret = histPassword,
                                                    revealed = isRevealed,
                                                    style = DeadboltTypography.secretMonospace
                                                )
                                            } else {
                                                Text(
                                                    text = "(Empty password)",
                                                    style = MaterialTheme.typography.bodySmall,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                                )
                                            }
                                        }
                                        if (snap.hasPassword) {
                                            IconButton(
                                                onClick = {
                                                    container.autoLockController.onUserInteraction()
                                                    revealedHistoryIndices[snap.index] = !isRevealed
                                                }
                                            ) {
                                                Icon(
                                                    imageVector = if (isRevealed) {
                                                        DeadboltIcons.VisibilityOff
                                                    } else {
                                                        DeadboltIcons.Visibility
                                                    },
                                                    contentDescription = "Reveal historical password"
                                                )
                                            }
                                            IconButton(
                                                onClick = {
                                                    scope.launch {
                                                        container.sessionManager.copyHistoryPassword(detail.uuid, snap.index)
                                                    }
                                                }
                                            ) {
                                                Icon(DeadboltIcons.ContentCopy, contentDescription = "Copy historical password")
                                            }
                                        }
                                        if (!detail.inRecycleBin) {
                                            TextButton(onClick = { pendingRestoreHistoryIndex = snap.index }) {
                                                Text("Restore")
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Quiet Metadata Footer
            Text(
                text = "Updated ${formatLocalBackupTimestamp(detail.lastModifiedEpochSeconds)} \u2022 " +
                    "Created ${formatLocalBackupTimestamp(detail.createdEpochSeconds)}",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 4.dp, vertical = 4.dp)
            )
            Spacer(Modifier.height(84.dp))
        }
    }

    if (showDeleteConfirm && detail != null) {
        SecureDialog(onDismissRequest = { showDeleteConfirm = false }) {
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
                        text = if (detail.inRecycleBin) "Delete Entry Permanently?" else "Move to Trash?",
                        style = MaterialTheme.typography.titleLarge
                    )
                    Text(
                        text = if (detail.inRecycleBin) {
                            "\"${detail.title}\" will be permanently erased and cannot be restored. It will also stay deleted when you merge future backups."
                        } else {
                            "\"${detail.title}\" will move to Trash. You can restore it at any time before emptying Trash."
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(
                        horizontalArrangement = Arrangement.End,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        TextButton(onClick = { showDeleteConfirm = false }) { Text("Cancel") }
                        Spacer(Modifier.width(8.dp))
                        Button(
                            onClick = {
                                showDeleteConfirm = false
                                scope.launch {
                                    val res = if (detail.inRecycleBin) {
                                        container.sessionManager.permanentlyDeleteEntry(detail.uuid)
                                    } else {
                                        container.sessionManager.moveEntryToRecycleBin(detail.uuid)
                                    }
                                    res.onSuccess {
                                        onDeletedOrMoved(
                                            if (detail.inRecycleBin) "Entry permanently deleted." else "Moved to Trash."
                                        )
                                    }.onFailure { err ->
                                        onShowMessage(err.message ?: "Operation failed.")
                                    }
                                }
                            },
                            colors = ButtonDefaults.buttonColors(
                                containerColor = MaterialTheme.colorScheme.error,
                                contentColor = MaterialTheme.colorScheme.onError
                            )
                        ) {
                            Text(if (detail.inRecycleBin) "Delete Forever" else "Move to Trash")
                        }
                    }
                }
            }
        }
    }

    val restoreIdx = pendingRestoreHistoryIndex
    if (restoreIdx != null && detail != null) {
        SecureDialog(onDismissRequest = { pendingRestoreHistoryIndex = null }) {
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
                        text = "Restore Historical Version?",
                        style = MaterialTheme.typography.titleLarge
                    )
                    Text(
                        text = "The selected historical snapshot will become the current version of this entry. Your current version will be safely archived into Password History.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(
                        horizontalArrangement = Arrangement.End,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        TextButton(onClick = { pendingRestoreHistoryIndex = null }) { Text("Cancel") }
                        Spacer(Modifier.width(8.dp))
                        Button(
                            onClick = {
                                pendingRestoreHistoryIndex = null
                                scope.launch {
                                    container.sessionManager.restoreHistoryVersion(detail.uuid, restoreIdx)
                                        .onSuccess { onShowMessage("Historical version restored.") }
                                        .onFailure { err -> onShowMessage(err.message ?: "Restore failed.") }
                                }
                            }
                        ) {
                            Text("Restore Version")
                        }
                    }
                }
            }
        }
    }

    if (showMoveToFolderSheet && detail != null) {
        FolderPickerSheet(
            groups = unlockedState.vaultSnapshot.groups,
            selectedGroupUuid = detail.groupUuid,
            title = "Move Entry To Folder",
            onSelect = { targetFolderUuid ->
                scope.launch {
                    container.sessionManager.moveEntryToGroup(detail.uuid, targetFolderUuid)
                        .onSuccess {
                            val folderName = unlockedState.vaultSnapshot.groups
                                .firstOrNull { it.uuid == targetFolderUuid }?.name ?: "Folder"
                            onShowMessage("Moved to \"$folderName\".")
                        }
                        .onFailure { err -> onShowMessage(err.message ?: "Failed to move entry.") }
                }
            },
            onDismiss = { showMoveToFolderSheet = false }
        )
    }

    val removeFileName = pendingRemoveAttachment
    if (removeFileName != null && detail != null) {
        SecureDialog(onDismissRequest = { pendingRemoveAttachment = null }) {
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
                        text = "Remove Attachment?",
                        style = MaterialTheme.typography.titleLarge
                    )
                    Text(
                        text = "\"$removeFileName\" will be detached from this entry.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(
                        horizontalArrangement = Arrangement.End,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        TextButton(onClick = { pendingRemoveAttachment = null }) { Text("Cancel") }
                        Spacer(Modifier.width(8.dp))
                        Button(
                            onClick = {
                                pendingRemoveAttachment = null
                                scope.launch {
                                    container.sessionManager.removeEntryAttachment(detail.uuid, removeFileName)
                                        .onSuccess { onShowMessage("Removed \"$removeFileName\".") }
                                        .onFailure { err -> onShowMessage(err.message ?: "Failed to remove attachment.") }
                                }
                            },
                            colors = ButtonDefaults.buttonColors(
                                containerColor = MaterialTheme.colorScheme.error,
                                contentColor = MaterialTheme.colorScheme.onError
                            )
                        ) {
                            Text("Remove")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun FormattedTotpCodeText(
    snapshot: LiveTotpSnapshot,
    color: androidx.compose.ui.graphics.Color
) {
    val annotated = snapshot.code.useChars { chars ->
        androidx.compose.ui.text.buildAnnotatedString {
            val splitAt = chars.size / 2
            for (i in chars.indices) {
                if (i == splitAt && chars.size >= 6) {
                    append(' ')
                }
                append(chars[i])
            }
        }
    }
    Text(
        text = annotated,
        style = MaterialTheme.typography.headlineSmall.copy(
            fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace
        ),
        color = color
    )
}
