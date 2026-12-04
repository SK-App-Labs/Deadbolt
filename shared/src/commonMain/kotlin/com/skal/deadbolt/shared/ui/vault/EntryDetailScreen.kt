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
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.unit.dp
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import com.skal.deadbolt.shared.session.EntryDetailMetadata
import com.skal.deadbolt.shared.session.EntrySecretBundle
import com.skal.deadbolt.shared.session.VaultSessionState
import com.skal.deadbolt.shared.ui.components.ColorCodedSecretText
import com.skal.deadbolt.shared.ui.components.PasswordStrengthMeter
import com.skal.deadbolt.shared.ui.components.SecureDialog
import com.skal.deadbolt.shared.ui.components.TimestampFormatter
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
import com.skal.deadbolt.shared.ui.theme.DeadboltThemeTokens
import com.skal.deadbolt.shared.ui.theme.DeadboltTypography
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

@OptIn(ExperimentalLayoutApi::class)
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
    var otpRevealed by remember(entryUuid) { mutableStateOf(false) }
    val revealedCustomFields = remember(entryUuid) { mutableStateMapOf<String, Boolean>() }
    val revealedHistoryIndices = remember(entryUuid) { mutableStateMapOf<Int, Boolean>() }
    var historyExpanded by remember(entryUuid) { mutableStateOf(false) }

    var showDeleteConfirm by remember(entryUuid) { mutableStateOf(false) }
    var pendingRestoreHistoryIndex by remember(entryUuid) { mutableStateOf<Int?>(null) }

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
        otpRevealed = false
        revealedCustomFields.clear()
        revealedHistoryIndices.clear()
        isLoading = false
    }

    // CRITICAL MEMORY HYGIENE: Zeroize every decrypted SecretChars copy immediately on leave.
    DisposableEffect(entryUuid) {
        onDispose {
            isDisposed = true
            secretBundle?.close()
            secretBundle = null
        }
    }

    if (isLoading) {
        Box(
            contentAlignment = Alignment.Center,
            modifier = modifier.fillMaxSize()
        ) {
            CircularProgressIndicator()
        }
        return
    }

    val detail = metadata
    val secrets = secretBundle
    if (detail == null || secrets == null) {
        Box(
            contentAlignment = Alignment.Center,
            modifier = modifier.fillMaxSize().padding(24.dp)
        ) {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text("Entry no longer available.", style = MaterialTheme.typography.titleMedium)
                OutlinedButton(onClick = onBack) { Text("Back to Vault") }
            }
        }
        return
    }

    val secColors = DeadboltThemeTokens.securityColors

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // Header Action Row
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            if (showBackButton) {
                IconButton(onClick = onBack) {
                    Icon(DeadboltIcons.ArrowBack, contentDescription = "Back")
                }
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = detail.title.ifBlank { "Untitled Entry" },
                    style = MaterialTheme.typography.headlineSmall
                )
                Text(
                    text = categoryDisplayLabel(detail.category),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            if (!detail.inRecycleBin) {
                OutlinedButton(onClick = onEdit) {
                    Icon(DeadboltIcons.Edit, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Edit")
                }
            }
        }

        if (detail.inRecycleBin) {
            Surface(
                color = secColors.warningContainer,
                contentColor = secColors.onWarningContainer,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.padding(14.dp)
                ) {
                    Text(
                        text = "This entry is in the Recycle Bin.",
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
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(DeadboltIcons.Restore, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Restore")
                        }
                        OutlinedButton(
                            onClick = { showDeleteConfirm = true },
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

        // Primary Credential Card
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(14.dp),
                modifier = Modifier.padding(16.dp)
            ) {
                // Username Row
                if (detail.username.isNotBlank()) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Username / Email",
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
                            Icon(DeadboltIcons.ContentCopy, contentDescription = "Copy username")
                        }
                    }
                    HorizontalDivider()
                }

                // Password Row
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Password",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Spacer(Modifier.height(4.dp))
                            if (detail.hasPassword) {
                                ColorCodedSecretText(
                                    secret = secrets.password,
                                    revealed = passwordRevealed,
                                    style = DeadboltTypography.secretMonospace
                                )
                            } else {
                                Text(
                                    text = "(No password set)",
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
                                    contentDescription = if (passwordRevealed) "Hide password" else "Reveal password"
                                )
                            }
                            IconButton(
                                onClick = {
                                    scope.launch { container.sessionManager.copyEntryPassword(detail.uuid) }
                                }
                            ) {
                                Icon(DeadboltIcons.ContentCopy, contentDescription = "Copy password")
                            }
                        }
                    }

                    if (detail.hasPassword) {
                        PasswordStrengthMeter(report = secrets.passwordStrength)
                    }
                }

                // TOTP Row (if present)
                val otpSecret = secrets.otpUri
                if (detail.hasOtp && otpSecret != null) {
                    HorizontalDivider()
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "TOTP Seed / URI",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Spacer(Modifier.height(4.dp))
                            ColorCodedSecretText(
                                secret = otpSecret,
                                revealed = otpRevealed,
                                style = DeadboltTypography.secretMonospace
                            )
                        }
                        IconButton(
                            onClick = {
                                container.autoLockController.onUserInteraction()
                                otpRevealed = !otpRevealed
                            }
                        ) {
                            Icon(
                                imageVector = if (otpRevealed) DeadboltIcons.VisibilityOff else DeadboltIcons.Visibility,
                                contentDescription = if (otpRevealed) "Hide TOTP" else "Reveal TOTP"
                            )
                        }
                        IconButton(
                            onClick = {
                                scope.launch { container.sessionManager.copyEntryOtp(detail.uuid) }
                            }
                        ) {
                            Icon(DeadboltIcons.ContentCopy, contentDescription = "Copy TOTP")
                        }
                    }
                }

                // URL Row (if present)
                if (detail.url.isNotBlank()) {
                    HorizontalDivider()
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Website / App URL",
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

        // Custom Fields Card
        if (detail.customFields.isNotEmpty()) {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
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
                        if (idx > 0) HorizontalDivider()
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = if (field.isProtected) "${field.name} (Protected)" else field.name,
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
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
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
                        if (detail.notes.isNotBlank()) HorizontalDivider()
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

        // Collapsible Password History Accordion
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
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
                            modifier = Modifier.size(20.dp)
                        )
                        Text(
                            text = "Password History (${detail.history.size})",
                            style = MaterialTheme.typography.titleMedium
                        )
                    }
                    Icon(
                        imageVector = if (historyExpanded) DeadboltIcons.ExpandLess else DeadboltIcons.ExpandMore,
                        contentDescription = if (historyExpanded) "Collapse history" else "Expand history"
                    )
                }

                if (historyExpanded) {
                    Spacer(Modifier.height(10.dp))
                    if (detail.history.isEmpty()) {
                        Text(
                            text = "Previous versions are automatically archived here whenever you edit this entry.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        detail.history.asReversed().forEachIndexed { displayIdx, snap ->
                            if (displayIdx > 0) {
                                HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))
                            }
                            val histPassword = secrets.historyPasswords[snap.index]
                            val isRevealed = revealedHistoryIndices[snap.index] == true
                            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text(
                                    text = TimestampFormatter.formatDateTimeUtc(snap.modifiedEpochSeconds),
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

        // Timestamps & Danger Actions
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.padding(16.dp)
            ) {
                Text(
                    text = "Created: ${TimestampFormatter.formatDateTimeUtc(detail.createdEpochSeconds)}",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = "Last Modified: ${TimestampFormatter.formatDateTimeUtc(detail.lastModifiedEpochSeconds)}",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (!detail.inRecycleBin) {
                    Spacer(Modifier.height(6.dp))
                    OutlinedButton(
                        onClick = { showDeleteConfirm = true },
                        colors = ButtonDefaults.outlinedButtonColors(
                            contentColor = MaterialTheme.colorScheme.error
                        ),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(DeadboltIcons.Delete, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Move to Recycle Bin")
                    }
                }
            }
        }
    }

    if (showDeleteConfirm) {
        SecureDialog(onDismissRequest = { showDeleteConfirm = false }) {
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
                        text = if (detail.inRecycleBin) "Delete Entry Permanently?" else "Move to Recycle Bin?",
                        style = MaterialTheme.typography.titleLarge
                    )
                    Text(
                        text = if (detail.inRecycleBin) {
                            "\"${detail.title}\" will be permanently erased and a KDBX deletion tombstone will be recorded. This cannot be undone."
                        } else {
                            "\"${detail.title}\" will move to the Recycle Bin. You can restore it at any time before emptying the bin."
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
                                            if (detail.inRecycleBin) "Entry permanently deleted." else "Moved to Recycle Bin."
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
                            Text(if (detail.inRecycleBin) "Delete Forever" else "Move to Bin")
                        }
                    }
                }
            }
        }
    }

    val restoreIdx = pendingRestoreHistoryIndex
    if (restoreIdx != null) {
        SecureDialog(onDismissRequest = { pendingRestoreHistoryIndex = null }) {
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
}
