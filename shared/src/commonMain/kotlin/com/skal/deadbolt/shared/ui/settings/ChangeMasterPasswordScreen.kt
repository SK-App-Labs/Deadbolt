package com.skal.deadbolt.shared.ui.settings

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.skal.deadbolt.core.crypto.envelope.SecretKey128
import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.generator.GeneratorPresets
import com.skal.deadbolt.core.generator.strength.PasswordStrengthEvaluator
import com.skal.deadbolt.core.generator.strength.PasswordStrengthReport
import com.skal.deadbolt.core.platform.storage.DocumentExportResult
import com.skal.deadbolt.core.platform.storage.KeyFileImportResult
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import com.skal.deadbolt.shared.session.ChangeCredentialsResult
import com.skal.deadbolt.shared.ui.components.ColorCodedSecretText
import com.skal.deadbolt.shared.ui.components.ExpandableOptionRow
import com.skal.deadbolt.shared.ui.components.PasswordStrengthPill
import com.skal.deadbolt.shared.ui.components.PlatformBackHandler
import com.skal.deadbolt.shared.ui.components.SecretPasswordField
import com.skal.deadbolt.shared.ui.components.contentEqualsSecret
import com.skal.deadbolt.shared.ui.components.contentEqualsSecretChars
import com.skal.deadbolt.shared.ui.components.extractSecretChars
import com.skal.deadbolt.shared.ui.components.replaceFromCharArray
import com.skal.deadbolt.shared.ui.components.wipeAndClear
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
import com.skal.deadbolt.shared.ui.theme.DeadboltTypography
import com.skal.deadbolt.shared.ui.theme.deadboltPrimaryButtonColors
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ChangeMasterPasswordScreen(
    container: DeadboltAppContainer,
    biometricReady: Boolean,
    biometricsCurrentlyEnabled: Boolean,
    onCancel: () -> Unit,
    onSuccess: (ChangeCredentialsResult) -> Unit,
    modifier: Modifier = Modifier
) {
    val scope = rememberCoroutineScope()
    val currentPasswordState = remember { TextFieldState() }
    val currentSecretKeyState = remember { TextFieldState() }
    var currentKeyFileBytes by remember { mutableStateOf<SecretBytes?>(null) }
    var currentKeyFileName by remember { mutableStateOf<String?>(null) }

    val newPasswordState = remember { TextFieldState() }
    val confirmNewPasswordState = remember { TextFieldState() }
    val newSecretKeyState = remember { TextFieldState() }
    var newKeyFileBytes by remember { mutableStateOf<SecretBytes?>(null) }
    var newKeyFileName by remember { mutableStateOf<String?>(null) }

    var generatedNewPasswordPreview by remember { mutableStateOf<SecretChars?>(null) }
    var generatedNewSecretKeyPreview by remember { mutableStateOf<SecretChars?>(null) }
    var confirmedRecordedOffline by remember { mutableStateOf(false) }
    var isExportingKit by remember { mutableStateOf(false) }
    var kitExportStatus by remember { mutableStateOf<String?>(null) }

    var showAdvancedFactors by remember { mutableStateOf(false) }
    var rewrapBiometrics by remember { mutableStateOf(biometricsCurrentlyEnabled && biometricReady) }
    var strengthReport by remember { mutableStateOf<PasswordStrengthReport?>(null) }
    var isUpdating by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }

    val requiresOfflineConfirmation =
        generatedNewPasswordPreview != null || generatedNewSecretKeyPreview != null

    LaunchedEffect(newPasswordState) {
        snapshotFlow {
            val seq = newPasswordState.text
            val report = if (seq.isEmpty()) {
                null
            } else {
                val chars = CharArray(seq.length) { idx -> seq[idx] }
                SecretChars.adopt(chars).use { PasswordStrengthEvaluator.evaluate(it) }
            }
            val matchesPreview = generatedNewPasswordPreview?.let { seq.contentEqualsSecretChars(it) } ?: true
            report to matchesPreview
        }.collectLatest { (report, matchesPreview) ->
            strengthReport = report
            if (!matchesPreview) {
                if (generatedNewPasswordPreview != null) {
                    confirmNewPasswordState.wipeAndClear()
                }
                generatedNewPasswordPreview?.close()
                generatedNewPasswordPreview = null
                if (generatedNewSecretKeyPreview == null) {
                    confirmedRecordedOffline = false
                }
            }
        }
    }

    LaunchedEffect(newSecretKeyState) {
        snapshotFlow {
            val seq = newSecretKeyState.text
            generatedNewSecretKeyPreview?.let { seq.contentEqualsSecretChars(it) } ?: true
        }.collectLatest { matchesPreview ->
            if (!matchesPreview) {
                generatedNewSecretKeyPreview?.close()
                generatedNewSecretKeyPreview = null
                kitExportStatus = null
                if (generatedNewPasswordPreview == null) {
                    confirmedRecordedOffline = false
                }
            }
        }
    }

    // CRITICAL MEMORY HYGIENE: Zero every password, generated preview, & key-file buffer on exit.
    DisposableEffect(Unit) {
        onDispose {
            currentPasswordState.wipeAndClear()
            currentSecretKeyState.wipeAndClear()
            newPasswordState.wipeAndClear()
            confirmNewPasswordState.wipeAndClear()
            newSecretKeyState.wipeAndClear()
            generatedNewPasswordPreview?.close()
            generatedNewPasswordPreview = null
            generatedNewSecretKeyPreview?.close()
            generatedNewSecretKeyPreview = null
            currentKeyFileBytes?.close()
            currentKeyFileBytes = null
            newKeyFileBytes?.close()
            newKeyFileBytes = null
        }
    }

    fun submitChange() {
        if (isUpdating || isExportingKit) return
        errorMessage = null

        if (newPasswordState.text.isEmpty()) {
            errorMessage = "Enter a new master password."
            return
        }
        if (generatedNewPasswordPreview == null && !newPasswordState.contentEqualsSecret(confirmNewPasswordState)) {
            errorMessage = "New master passwords do not match."
            return
        }
        if (requiresOfflineConfirmation && !confirmedRecordedOffline) {
            errorMessage = "Confirm that you have recorded the generated credentials offline."
            return
        }

        isUpdating = true
        scope.launch {
            var currentPwd: SecretChars? = null
            var currentSk: SecretBytes? = null
            var newSk: SecretBytes? = null
            var newPwd: SecretChars? = null
            var curKfCopy: SecretBytes? = null
            var newKfCopy: SecretBytes? = null
            try {
                currentPwd = if (currentPasswordState.text.isNotEmpty()) {
                    currentPasswordState.extractSecretChars(clearAfter = false)
                } else {
                    null
                }
                currentSk = if (currentSecretKeyState.text.isNotEmpty()) {
                    val raw = currentSecretKeyState.extractSecretChars(clearAfter = false)
                    try {
                        SecretKey128.parse(raw)
                    } catch (e: IllegalArgumentException) {
                        errorMessage = "Current Secret Key invalid: ${e.message}"
                        return@launch
                    } finally {
                        raw.close()
                    }
                } else {
                    null
                }
                newSk = if (newSecretKeyState.text.isNotEmpty()) {
                    val raw = newSecretKeyState.extractSecretChars(clearAfter = false)
                    try {
                        SecretKey128.parse(raw)
                    } catch (e: IllegalArgumentException) {
                        errorMessage = "New Secret Key invalid: ${e.message}"
                        return@launch
                    } finally {
                        raw.close()
                    }
                } else {
                    null
                }
                newPwd = newPasswordState.extractSecretChars(clearAfter = false)
                curKfCopy = currentKeyFileBytes?.let { SecretBytes.adopt(it.copyBytes()) }
                newKfCopy = newKeyFileBytes?.let { SecretBytes.adopt(it.copyBytes()) }

                val res = container.sessionManager.changeMasterCredentials(
                    currentPassword = currentPwd,
                    currentSecretKey = currentSk,
                    currentKeyFile = curKfCopy,
                    newPassword = newPwd,
                    newSecretKey = newSk,
                    newKeyFile = newKfCopy,
                    rewrapBiometrics = rewrapBiometrics
                )
                // Ownership transferred to changeMasterCredentials, which closes them in finally.
                currentPwd = null
                currentSk = null
                newSk = null
                newPwd = null
                curKfCopy = null
                newKfCopy = null

                res.onSuccess { changeResult ->
                    currentPasswordState.wipeAndClear()
                    currentSecretKeyState.wipeAndClear()
                    newPasswordState.wipeAndClear()
                    confirmNewPasswordState.wipeAndClear()
                    newSecretKeyState.wipeAndClear()
                    generatedNewPasswordPreview?.close()
                    generatedNewPasswordPreview = null
                    generatedNewSecretKeyPreview?.close()
                    generatedNewSecretKeyPreview = null
                    currentKeyFileBytes?.close()
                    currentKeyFileBytes = null
                    currentKeyFileName = null
                    newKeyFileBytes?.close()
                    newKeyFileBytes = null
                    newKeyFileName = null
                    onSuccess(changeResult)
                }.onFailure { err ->
                    errorMessage = err.message ?: "Failed to update Master Password."
                }
            } finally {
                currentPwd?.close()
                currentSk?.close()
                newSk?.close()
                newPwd?.close()
                curKfCopy?.close()
                newKfCopy?.close()
                isUpdating = false
            }
        }
    }

    PlatformBackHandler(enabled = true) {
        if (!isUpdating && !isExportingKit) {
            onCancel()
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(
                        onClick = onCancel,
                        enabled = !isUpdating && !isExportingKit
                    ) {
                        Icon(DeadboltIcons.Close, contentDescription = "Close")
                    }
                },
                title = {
                    Text(
                        text = "Change Master Password",
                        style = MaterialTheme.typography.titleMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                },
                actions = {
                    Button(
                        onClick = ::submitChange,
                        enabled = !isUpdating && !isExportingKit &&
                            (!requiresOfflineConfirmation || confirmedRecordedOffline),
                        colors = deadboltPrimaryButtonColors(),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.padding(end = 8.dp)
                    ) {
                        if (isUpdating) {
                            CircularProgressIndicator(
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(Modifier.width(8.dp))
                        }
                        Text(if (isUpdating) "Saving..." else "Save")
                    }
                }
            )
        },
        modifier = modifier.fillMaxSize()
    ) { innerPadding ->
        Column(
            verticalArrangement = Arrangement.spacedBy(14.dp),
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 12.dp)
        ) {
            Text(
                text = "Re-encrypts your offline vault with new credentials.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            if (errorMessage != null) {
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer,
                    contentColor = MaterialTheme.colorScheme.onErrorContainer,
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

            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                    modifier = Modifier.padding(16.dp)
                ) {
                    SecretPasswordField(
                        state = currentPasswordState,
                        label = "Current Master Password",
                        placeholder = "Enter current master password",
                        enabled = !isUpdating,
                        imeAction = ImeAction.Next,
                        wipeOnDispose = false
                    )

                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                    SecretPasswordField(
                        state = newPasswordState,
                        label = "New Master Password",
                        placeholder = "Enter strong new password or passphrase",
                        enabled = !isUpdating,
                        imeAction = if (generatedNewPasswordPreview == null) ImeAction.Next else ImeAction.Done,
                        onKeyboardSubmit = if (generatedNewPasswordPreview == null) null else ::submitChange,
                        wipeOnDispose = false
                    )

                    if (generatedNewPasswordPreview == null) {
                        SecretPasswordField(
                            state = confirmNewPasswordState,
                            label = "Confirm New Master Password",
                            placeholder = "Re-enter new master password",
                            enabled = !isUpdating,
                            imeAction = ImeAction.Done,
                            onKeyboardSubmit = ::submitChange,
                            wipeOnDispose = false
                        )
                    }

                    PasswordStrengthPill(report = strengthReport, expandable = true)

                    FilledTonalButton(
                        onClick = {
                            container.secretGenerator
                                .generatePassphrase(GeneratorPresets.MASTER_PASSWORD)
                                .use { generated ->
                                    generated.secret.useChars { chars ->
                                        generatedNewPasswordPreview?.close()
                                        generatedNewPasswordPreview = SecretChars.adopt(chars.copyOf())
                                        newPasswordState.replaceFromCharArray(chars)
                                        confirmNewPasswordState.wipeAndClear()
                                        confirmedRecordedOffline = false
                                    }
                                }
                        },
                        enabled = !isUpdating,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Generate 7-Word Passphrase")
                    }

                    val passwordPreview = generatedNewPasswordPreview
                    if (passwordPreview != null && !passwordPreview.isDestroyed) {
                        Surface(
                            color = MaterialTheme.colorScheme.surfaceContainerHigh,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                                modifier = Modifier.padding(12.dp)
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text(
                                        text = "Generated Passphrase (Record Offline)",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = MaterialTheme.colorScheme.primary
                                    )
                                    IconButton(
                                        onClick = {
                                            container.secureClipboard.copySecret(
                                                label = "New Master Password",
                                                secret = passwordPreview
                                            )
                                        },
                                        enabled = !isUpdating
                                    ) {
                                        Icon(
                                            imageVector = DeadboltIcons.ContentCopy,
                                            contentDescription = "Copy generated master password"
                                        )
                                    }
                                }
                                ColorCodedSecretText(
                                    secret = passwordPreview,
                                    revealed = true,
                                    separator = '-',
                                    style = DeadboltTypography.secretMonospace
                                )
                            }
                        }
                    }
                }
            }

            ExpandableOptionRow(
                title = "Secret Key or Key File",
                subtitle = if (!showAdvancedFactors) {
                    "Optional 128-bit secret key or hardware key file"
                } else {
                    null
                },
                expanded = showAdvancedFactors,
                onToggle = { showAdvancedFactors = !showAdvancedFactors },
                enabled = !isUpdating
            )

            val hasHiddenFactors = !showAdvancedFactors && (
                currentSecretKeyState.text.isNotEmpty() ||
                    currentKeyFileBytes != null ||
                    newSecretKeyState.text.isNotEmpty() ||
                    newKeyFileBytes != null
                )
            if (hasHiddenFactors) {
                val activeSummary = buildList {
                    if (currentSecretKeyState.text.isNotEmpty()) add("Current Secret Key")
                    if (currentKeyFileBytes != null) add("Current Key File (${currentKeyFileName ?: "selected"})")
                    if (newSecretKeyState.text.isNotEmpty()) add("New Secret Key")
                    if (newKeyFileBytes != null) add("New Key File (${newKeyFileName ?: "selected"})")
                }.joinToString(" \u2022 ")
                Surface(
                    color = MaterialTheme.colorScheme.secondaryContainer,
                    contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                    ) {
                        Text(
                            text = "Active: $activeSummary",
                            style = MaterialTheme.typography.labelMedium,
                            modifier = Modifier.weight(1f)
                        )
                        TextButton(
                            onClick = {
                                currentSecretKeyState.wipeAndClear()
                                currentKeyFileBytes?.close()
                                currentKeyFileBytes = null
                                currentKeyFileName = null
                                newSecretKeyState.wipeAndClear()
                                generatedNewSecretKeyPreview?.close()
                                generatedNewSecretKeyPreview = null
                                kitExportStatus = null
                                newKeyFileBytes?.close()
                                newKeyFileBytes = null
                                newKeyFileName = null
                                if (generatedNewPasswordPreview == null) {
                                    confirmedRecordedOffline = false
                                }
                            },
                            enabled = !isUpdating
                        ) {
                            Text("Clear")
                        }
                    }
                }
            }

            AnimatedVisibility(visible = showAdvancedFactors) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                        modifier = Modifier.padding(16.dp)
                    ) {
                        SecretPasswordField(
                            state = currentSecretKeyState,
                            label = "Current Secret Key (Optional)",
                            placeholder = "DB1-...",
                            enabled = !isUpdating,
                            wipeOnDispose = false
                        )
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            OutlinedButton(
                                onClick = {
                                    scope.launch {
                                        when (val res = container.sessionManager.pickKeyFileViaSaf()) {
                                            is KeyFileImportResult.Success -> {
                                                currentKeyFileBytes?.close()
                                                currentKeyFileBytes = res.keyFileBytes
                                                currentKeyFileName = res.displayName
                                            }
                                            is KeyFileImportResult.Error -> errorMessage = res.message
                                            is KeyFileImportResult.FileTooLarge -> errorMessage = "Key file too large."
                                            KeyFileImportResult.Cancelled -> Unit
                                        }
                                    }
                                },
                                enabled = !isUpdating,
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(
                                    text = currentKeyFileName ?: "Select Current Key File",
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            if (currentKeyFileBytes != null) {
                                TextButton(
                                    onClick = {
                                        currentKeyFileBytes?.close()
                                        currentKeyFileBytes = null
                                        currentKeyFileName = null
                                    },
                                    enabled = !isUpdating
                                ) {
                                    Text("Clear")
                                }
                            }
                        }

                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                        SecretPasswordField(
                            state = newSecretKeyState,
                            label = "New Secret Key (Optional)",
                            placeholder = "DB1-...",
                            enabled = !isUpdating,
                            wipeOnDispose = false
                        )
                        FilledTonalButton(
                            onClick = {
                                SecretKey128.generate().use { raw ->
                                    val formatted = SecretKey128.format(raw)
                                    generatedNewSecretKeyPreview?.close()
                                    generatedNewSecretKeyPreview = formatted
                                    formatted.useChars { chars ->
                                        newSecretKeyState.replaceFromCharArray(chars)
                                    }
                                    confirmedRecordedOffline = false
                                    kitExportStatus = null
                                }
                            },
                            enabled = !isUpdating,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Generate Fresh 128-bit Secret Key")
                        }
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            OutlinedButton(
                                onClick = {
                                    scope.launch {
                                        when (val res = container.sessionManager.pickKeyFileViaSaf()) {
                                            is KeyFileImportResult.Success -> {
                                                newKeyFileBytes?.close()
                                                newKeyFileBytes = res.keyFileBytes
                                                newKeyFileName = res.displayName
                                            }
                                            is KeyFileImportResult.Error -> errorMessage = res.message
                                            is KeyFileImportResult.FileTooLarge -> errorMessage = "Key file too large."
                                            KeyFileImportResult.Cancelled -> Unit
                                        }
                                    }
                                },
                                enabled = !isUpdating,
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(
                                    text = newKeyFileName ?: "Select New Key File",
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            if (newKeyFileBytes != null) {
                                TextButton(
                                    onClick = {
                                        newKeyFileBytes?.close()
                                        newKeyFileBytes = null
                                        newKeyFileName = null
                                    },
                                    enabled = !isUpdating
                                ) {
                                    Text("Clear")
                                }
                            }
                        }
                    }
                }
            }

            val secretKeyPreview = generatedNewSecretKeyPreview
            if (secretKeyPreview != null && !secretKeyPreview.isDestroyed) {
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.padding(14.dp)
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = "Generated 128-bit Secret Key (Required on Future Unlocks)",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.weight(1f)
                            )
                            IconButton(
                                onClick = {
                                    container.secureClipboard.copySecret(
                                        label = "New 128-bit Secret Key",
                                        secret = secretKeyPreview
                                    )
                                },
                                enabled = !isUpdating
                            ) {
                                Icon(
                                    imageVector = DeadboltIcons.ContentCopy,
                                    contentDescription = "Copy generated secret key"
                                )
                            }
                        }
                        ColorCodedSecretText(
                            secret = secretKeyPreview,
                            revealed = true,
                            separator = '-',
                            style = DeadboltTypography.secretMonospace
                        )
                        OutlinedButton(
                            onClick = {
                                if (isExportingKit || isUpdating) return@OutlinedButton
                                isExportingKit = true
                                kitExportStatus = null
                                scope.launch {
                                    var copyForPdf: SecretChars? = null
                                    try {
                                        copyForPdf = SecretChars.adopt(secretKeyPreview.copyChars())
                                        val res = container.sessionManager.exportEmergencyKitPdf(
                                            secretKeyToInclude = copyForPdf
                                        )
                                        copyForPdf = null
                                        kitExportStatus = when (res) {
                                            is DocumentExportResult.Success ->
                                                "Emergency Kit saved: ${res.displayName}"
                                            DocumentExportResult.Cancelled ->
                                                "Emergency Kit export cancelled."
                                            is DocumentExportResult.Error ->
                                                res.message
                                        }
                                    } finally {
                                        copyForPdf?.close()
                                        isExportingKit = false
                                    }
                                }
                            },
                            enabled = !isExportingKit && !isUpdating,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(
                                imageVector = DeadboltIcons.Download,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(if (isExportingKit) "Exporting PDF..." else "Export Emergency Kit PDF")
                        }
                        if (kitExportStatus != null) {
                            Text(
                                text = kitExportStatus.orEmpty(),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }

            if (requiresOfflineConfirmation) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(enabled = !isUpdating) {
                            confirmedRecordedOffline = !confirmedRecordedOffline
                        }
                ) {
                    Checkbox(
                        checked = confirmedRecordedOffline,
                        onCheckedChange = { confirmedRecordedOffline = it },
                        enabled = !isUpdating
                    )
                    Text(
                        text = "I have recorded these generated credentials offline",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }

            if (biometricReady) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 12.dp)
                    ) {
                        Text(
                            text = if (biometricsCurrentlyEnabled) {
                                "Keep biometric unlock enabled"
                            } else {
                                "Enable biometric unlock"
                            },
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.weight(1f)
                        )
                        Switch(
                            checked = rewrapBiometrics,
                            onCheckedChange = { rewrapBiometrics = it },
                            enabled = !isUpdating
                        )
                    }
                }
            }

            Spacer(Modifier.height(84.dp))
        }
    }
}
