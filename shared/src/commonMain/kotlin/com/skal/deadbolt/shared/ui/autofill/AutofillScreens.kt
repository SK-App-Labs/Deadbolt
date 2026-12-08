package com.skal.deadbolt.shared.ui.autofill

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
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
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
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
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import com.skal.deadbolt.shared.session.AutofillCandidateSummary
import com.skal.deadbolt.shared.session.AutofillCertStatus
import com.skal.deadbolt.shared.session.AutofillFillPayload
import com.skal.deadbolt.shared.session.AutofillQueryResult
import com.skal.deadbolt.shared.session.VaultSessionState
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
import com.skal.deadbolt.shared.ui.theme.DeadboltTheme
import com.skal.deadbolt.shared.ui.theme.DeadboltThemeTokens
import com.skal.deadbolt.shared.ui.theme.deadboltPrimaryButtonColors
import com.skal.deadbolt.shared.ui.unlock.UnlockVaultScreen
import kotlinx.coroutines.launch

@Composable
fun AutofillAuthHostScreen(
    container: DeadboltAppContainer,
    targetPackage: String?,
    targetCertSha256: String?,
    targetWebDomain: String?,
    preselectedEntryUuid: String?,
    onPopulateDataset: (AutofillFillPayload) -> String?,
    onCancel: () -> Unit
) {
    DeadboltTheme {
        val sessionState by container.sessionManager.state.collectAsState()
        when (val state = sessionState) {
            VaultSessionState.Initializing -> {
                Surface(modifier = Modifier.fillMaxSize()) {
                    Column(
                        verticalArrangement = Arrangement.Center,
                        horizontalAlignment = Alignment.CenterHorizontally,
                        modifier = Modifier.fillMaxSize().padding(24.dp)
                    ) {
                        CircularProgressIndicator()
                        Spacer(Modifier.height(12.dp))
                        Text("Initializing Deadbolt...")
                    }
                }
            }

            VaultSessionState.NeedsOnboarding -> {
                AutofillNoticeScreen(
                    title = "No Deadbolt Vault Found",
                    message = "Open the Deadbolt app to create or restore a vault before using Autofill.",
                    onClose = onCancel
                )
            }

            is VaultSessionState.Locked -> {
                UnlockVaultScreen(
                    container = container,
                    lockedState = state
                )
            }

            is VaultSessionState.Unlocked -> {
                AutofillCandidatePickerScreen(
                    container = container,
                    vaultRevision = state.vaultRevision,
                    targetPackage = targetPackage,
                    targetCertSha256 = targetCertSha256,
                    targetWebDomain = targetWebDomain,
                    preselectedEntryUuid = preselectedEntryUuid,
                    onPopulateDataset = onPopulateDataset,
                    onCancel = onCancel
                )
            }
        }
    }
}

@Composable
fun AutofillSaveHostScreen(
    container: DeadboltAppContainer,
    hasPendingSave: Boolean,
    initialUsername: String,
    passwordLength: Int,
    targetPackage: String?,
    targetCertSha256: String?,
    targetWebDomain: String?,
    onSaveConfirmed: suspend (title: String, username: String, url: String, pinCert: Boolean) -> Result<Unit>,
    onCancel: () -> Unit
) {
    DeadboltTheme {
        if (!hasPendingSave) {
            AutofillNoticeScreen(
                title = "Save Request Expired",
                message = "For security, captured Autofill credentials expire after 60 seconds.",
                onClose = onCancel
            )
            return@DeadboltTheme
        }

        val sessionState by container.sessionManager.state.collectAsState()
        when (val state = sessionState) {
            VaultSessionState.Initializing -> {
                Surface(modifier = Modifier.fillMaxSize()) {
                    Column(
                        verticalArrangement = Arrangement.Center,
                        horizontalAlignment = Alignment.CenterHorizontally,
                        modifier = Modifier.fillMaxSize()
                    ) {
                        CircularProgressIndicator()
                    }
                }
            }

            VaultSessionState.NeedsOnboarding -> {
                AutofillNoticeScreen(
                    title = "No Deadbolt Vault Found",
                    message = "Open Deadbolt to create a vault before saving Autofill logins.",
                    onClose = onCancel
                )
            }

            is VaultSessionState.Locked -> {
                UnlockVaultScreen(
                    container = container,
                    lockedState = state
                )
            }

            is VaultSessionState.Unlocked -> {
                AutofillSaveConfirmScreen(
                    initialUsername = initialUsername,
                    passwordLength = passwordLength,
                    targetPackage = targetPackage,
                    targetCertSha256 = targetCertSha256,
                    targetWebDomain = targetWebDomain,
                    onSaveConfirmed = onSaveConfirmed,
                    onCancel = onCancel
                )
            }
        }
    }
}

@Composable
private fun AutofillNoticeScreen(
    title: String,
    message: String,
    onClose: () -> Unit
) {
    Surface(modifier = Modifier.fillMaxSize()) {
        Column(
            verticalArrangement = Arrangement.spacedBy(12.dp, Alignment.CenterVertically),
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier.fillMaxSize().padding(24.dp)
        ) {
            Icon(
                imageVector = DeadboltIcons.Shield,
                contentDescription = null,
                modifier = Modifier.size(40.dp)
            )
            Text(text = title, style = MaterialTheme.typography.titleLarge)
            Text(
                text = message,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Button(onClick = onClose, colors = deadboltPrimaryButtonColors()) {
                Text("Close")
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AutofillCandidatePickerScreen(
    container: DeadboltAppContainer,
    vaultRevision: Long,
    targetPackage: String?,
    targetCertSha256: String?,
    targetWebDomain: String?,
    preselectedEntryUuid: String?,
    onPopulateDataset: (AutofillFillPayload) -> String?,
    onCancel: () -> Unit
) {
    val scope = rememberCoroutineScope()
    val secColors = DeadboltThemeTokens.securityColors

    var queryResult by remember { mutableStateOf<AutofillQueryResult?>(null) }
    var showAllEntries by remember { mutableStateOf(false) }
    var searchText by remember { mutableStateOf("") }
    var isBusy by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var attemptedAutoFill by remember(preselectedEntryUuid) { mutableStateOf(false) }

    suspend fun performFill(entryUuidHex: String): String? {
        val payload = container.sessionManager.readAutofillFillPayload(
            entryUuidHex = entryUuidHex,
            autoCopyTotp = true,
            targetPackageName = targetPackage,
            targetPackageCertSha256 = targetCertSha256
        ).getOrElse { err ->
            return err.message ?: "Unable to read entry credentials."
        }
        return payload.use { fill ->
            onPopulateDataset(fill)
        }
    }

    LaunchedEffect(vaultRevision, targetPackage, targetCertSha256, targetWebDomain) {
        val res = container.sessionManager.queryAutofillCandidates(
            packageName = targetPackage,
            packageCertSha256 = targetCertSha256,
            webDomain = targetWebDomain
        )
        res.onSuccess { qr ->
            queryResult = qr
            if (!attemptedAutoFill && preselectedEntryUuid != null) {
                attemptedAutoFill = true
                val isBlocked = qr.blockedCandidates.any { it.entryUuidHex == preselectedEntryUuid }
                val isValidMatch = qr.candidates.any { it.entryUuidHex == preselectedEntryUuid }
                if (!isBlocked && isValidMatch) {
                    isBusy = true
                    val err = performFill(preselectedEntryUuid)
                    isBusy = false
                    if (err != null) errorMessage = err
                }
            }
        }.onFailure { err ->
            errorMessage = err.message ?: "Failed to query vault entries."
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("Deadbolt Autofill", style = MaterialTheme.typography.titleMedium)
                        Text(
                            text = targetWebDomain ?: targetPackage ?: "Select credential",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                },
                actions = {
                    TextButton(onClick = onCancel, enabled = !isBusy) {
                        Text("Cancel")
                    }
                }
            )
        }
    ) { innerPadding ->
        val qr = queryResult
        Column(
            verticalArrangement = Arrangement.spacedBy(12.dp),
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 16.dp, vertical = 10.dp)
        ) {
            if (qr == null) {
                Column(
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally,
                    modifier = Modifier.fillMaxSize()
                ) {
                    CircularProgressIndicator()
                }
                return@Scaffold
            }

            if (qr.hasBlockedSignatureMismatch) {
                Surface(
                    color = secColors.dangerContainer,
                    contentColor = secColors.onDangerContainer,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                        modifier = Modifier.padding(14.dp)
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(
                                imageVector = DeadboltIcons.Warning,
                                contentDescription = null,
                                modifier = Modifier.size(20.dp)
                            )
                            Text(
                                text = "APK Signing Certificate Mismatch \u2014 Autofill Blocked",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                        val blocked = qr.blockedCandidates.first()
                        Text(
                            text = "The app ${targetPackage.orEmpty()} has a different signing certificate than the one pinned on \"${blocked.title}\". " +
                                "Deadbolt blocked autofill to protect against impersonating or re-signed apps.",
                            style = MaterialTheme.typography.bodySmall
                        )
                        if (blocked.expectedCertFingerprint != null) {
                            Text(
                                text = "Pinned: ${blocked.expectedCertFingerprint.take(24)}...",
                                style = MaterialTheme.typography.labelSmall
                            )
                        }
                        if (blocked.actualCertFingerprint != null) {
                            Text(
                                text = "Actual: ${blocked.actualCertFingerprint.take(24)}...",
                                style = MaterialTheme.typography.labelSmall
                            )
                        }
                    }
                }
            }

            if (errorMessage != null) {
                Surface(
                    color = secColors.dangerContainer,
                    contentColor = secColors.onDangerContainer,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = errorMessage.orEmpty(),
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            }

            val hasOnlyBlocked = qr.candidates.isEmpty() && qr.blockedCandidates.isNotEmpty()
            val browsingAll = showAllEntries || (qr.candidates.isEmpty() && !hasOnlyBlocked)

            if (browsingAll) {
                OutlinedTextField(
                    value = searchText,
                    onValueChange = { searchText = it },
                    label = { Text("Search all vault logins") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }

            val displayedList = remember(qr, browsingAll, searchText) {
                val baseList = if (browsingAll) qr.allActiveEntries else qr.candidates
                val clean = searchText.trim()
                if (clean.isEmpty()) {
                    baseList
                } else {
                    baseList.filter {
                        it.title.contains(clean, ignoreCase = true) ||
                            it.username.contains(clean, ignoreCase = true) ||
                            it.url.contains(clean, ignoreCase = true)
                    }
                }
            }

            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = if (!browsingAll) {
                        "Matching Logins (${displayedList.size})"
                    } else {
                        "Other Vault Entries (${displayedList.size})"
                    },
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (qr.candidates.isNotEmpty() || hasOnlyBlocked) {
                    TextButton(onClick = { showAllEntries = !showAllEntries }) {
                        Text(if (showAllEntries) "Hide Other Entries" else "Browse Other Entries")
                    }
                }
            }

            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.weight(1f)
            ) {
                items(displayedList, key = { it.entryUuidHex }) { candidate ->
                    AutofillCandidateCard(
                        candidate = candidate,
                        targetPackage = targetPackage,
                        targetCertSha256 = targetCertSha256,
                        enabled = !isBusy,
                        onSelect = {
                            if (isBusy) return@AutofillCandidateCard
                            isBusy = true
                            errorMessage = null
                            scope.launch {
                                val err = performFill(candidate.entryUuidHex)
                                isBusy = false
                                if (err != null) errorMessage = err
                            }
                        },
                        onPinAndFill = {
                            if (isBusy || targetPackage == null) return@AutofillCandidateCard
                            isBusy = true
                            errorMessage = null
                            scope.launch {
                                val pinRes = container.sessionManager.pinAndroidAppBinding(
                                    entryUuidHex = candidate.entryUuidHex,
                                    packageName = targetPackage,
                                    certSha256Fingerprint = targetCertSha256
                                )
                                if (pinRes.isFailure) {
                                    isBusy = false
                                    errorMessage = pinRes.exceptionOrNull()?.message
                                        ?: "Failed to pin Android app binding."
                                    return@launch
                                }
                                val err = performFill(candidate.entryUuidHex)
                                isBusy = false
                                if (err != null) errorMessage = err
                            }
                        }
                    )
                }
            }
        }
    }
}

@Composable
private fun AutofillCandidateCard(
    candidate: AutofillCandidateSummary,
    targetPackage: String?,
    targetCertSha256: String?,
    enabled: Boolean,
    onSelect: () -> Unit,
    onPinAndFill: () -> Unit
) {
    val secColors = DeadboltThemeTokens.securityColors
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        modifier = Modifier
            .fillMaxWidth()
            .clickable(enabled = enabled && !candidate.isBlocked, onClick = onSelect)
    ) {
        Column(
            verticalArrangement = Arrangement.spacedBy(6.dp),
            modifier = Modifier.padding(14.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = candidate.title,
                    style = MaterialTheme.typography.titleSmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Spacer(Modifier.width(8.dp))
                when (candidate.certStatus) {
                    AutofillCertStatus.VERIFIED_PINNED -> {
                        Surface(
                            color = secColors.verifiedContainer,
                            contentColor = secColors.onVerifiedContainer,
                            shape = RoundedCornerShape(8.dp)
                        ) {
                            Text(
                                text = "Verified APK",
                                style = MaterialTheme.typography.labelSmall,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                            )
                        }
                    }

                    AutofillCertStatus.UNPINNED_PACKAGE -> {
                        Surface(
                            color = secColors.warningContainer,
                            contentColor = secColors.onWarningContainer,
                            shape = RoundedCornerShape(8.dp)
                        ) {
                            Text(
                                text = "Unpinned App",
                                style = MaterialTheme.typography.labelSmall,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                            )
                        }
                    }

                    AutofillCertStatus.MISMATCH_BLOCKED -> {
                        Surface(
                            color = secColors.dangerContainer,
                            contentColor = secColors.onDangerContainer,
                            shape = RoundedCornerShape(8.dp)
                        ) {
                            Text(
                                text = "Blocked",
                                style = MaterialTheme.typography.labelSmall,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                            )
                        }
                    }

                    AutofillCertStatus.NOT_APPLICABLE -> Unit
                }
            }

            if (candidate.username.isNotBlank()) {
                Text(
                    text = candidate.username,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            if (candidate.hasTotp) {
                Text(
                    text = "2FA code will auto-copy to secure clipboard (30s wipe)",
                    style = MaterialTheme.typography.labelSmall,
                    color = secColors.onVerifiedContainer
                )
            }

            if (targetPackage != null &&
                targetCertSha256 != null &&
                candidate.certStatus != AutofillCertStatus.VERIFIED_PINNED &&
                candidate.certStatus != AutofillCertStatus.MISMATCH_BLOCKED
            ) {
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                OutlinedButton(
                    onClick = onPinAndFill,
                    enabled = enabled,
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Pin App Signature & Autofill")
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AutofillSaveConfirmScreen(
    initialUsername: String,
    passwordLength: Int,
    targetPackage: String?,
    targetCertSha256: String?,
    targetWebDomain: String?,
    onSaveConfirmed: suspend (title: String, username: String, url: String, pinCert: Boolean) -> Result<Unit>,
    onCancel: () -> Unit
) {
    val scope = rememberCoroutineScope()
    val secColors = DeadboltThemeTokens.securityColors

    val defaultTitle = remember(targetWebDomain, targetPackage) {
        val rawDomain = targetWebDomain
            ?.removePrefix("https://")
            ?.removePrefix("http://")
            ?.substringBefore('/')
        rawDomain?.takeIf { it.isNotBlank() }
            ?: targetPackage?.substringAfterLast('.')?.replaceFirstChar { it.uppercaseChar() }
            ?: "Saved Login"
    }

    var title by remember { mutableStateOf(defaultTitle) }
    var username by remember { mutableStateOf(initialUsername) }
    var url by remember { mutableStateOf(targetWebDomain.orEmpty()) }
    var pinAppCert by remember {
        mutableStateOf(targetPackage != null && targetCertSha256 != null)
    }
    var isSaving by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Save Login to Deadbolt") },
                actions = {
                    TextButton(onClick = onCancel, enabled = !isSaving) {
                        Text("Cancel")
                    }
                }
            )
        }
    ) { innerPadding ->
        Column(
            verticalArrangement = Arrangement.spacedBy(14.dp),
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 12.dp)
        ) {
            OutlinedTextField(
                value = title,
                onValueChange = { title = it },
                label = { Text("Entry Title") },
                singleLine = true,
                enabled = !isSaving,
                modifier = Modifier.fillMaxWidth()
            )

            OutlinedTextField(
                value = username,
                onValueChange = { username = it },
                label = { Text("Username / Email") },
                singleLine = true,
                enabled = !isSaving,
                modifier = Modifier.fillMaxWidth()
            )

            OutlinedTextField(
                value = url,
                onValueChange = { url = it },
                label = { Text("Website URL (Optional)") },
                singleLine = true,
                enabled = !isSaving,
                modifier = Modifier.fillMaxWidth()
            )

            Surface(
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = "Password captured in protected memory ($passwordLength characters)",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(14.dp)
                )
            }

            if (targetPackage != null) {
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        modifier = Modifier.padding(14.dp)
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Bind & Pin Android App",
                                style = MaterialTheme.typography.bodyMedium
                            )
                            Text(
                                text = buildString {
                                    append(targetPackage)
                                    if (targetCertSha256 != null) {
                                        append("\nSHA-256: ${targetCertSha256.take(23)}...")
                                    }
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        if (targetCertSha256 != null) {
                            Switch(
                                checked = pinAppCert,
                                enabled = !isSaving,
                                onCheckedChange = { pinAppCert = it }
                            )
                        }
                    }
                }
            }

            if (errorMessage != null) {
                Surface(
                    color = secColors.dangerContainer,
                    contentColor = secColors.onDangerContainer,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = errorMessage.orEmpty(),
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            }

            Spacer(Modifier.height(4.dp))

            Row(
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                OutlinedButton(
                    onClick = onCancel,
                    enabled = !isSaving,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Discard")
                }

                Button(
                    onClick = {
                        if (isSaving) return@Button
                        isSaving = true
                        errorMessage = null
                        scope.launch {
                            val res = onSaveConfirmed(title, username, url, pinAppCert)
                            isSaving = false
                            res.onFailure { err ->
                                errorMessage = err.message ?: "Failed to save login."
                            }
                        }
                    },
                    enabled = !isSaving,
                    colors = deadboltPrimaryButtonColors(),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Text(if (isSaving) "Saving..." else "Save Login")
                }
            }
        }
    }
}
