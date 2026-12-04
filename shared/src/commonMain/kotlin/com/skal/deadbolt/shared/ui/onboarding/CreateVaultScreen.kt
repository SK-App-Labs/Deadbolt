package com.skal.deadbolt.shared.ui.onboarding

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.input.rememberTextFieldState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.skal.deadbolt.core.crypto.envelope.SecretKey128
import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.generator.GeneratorPresets
import com.skal.deadbolt.core.generator.strength.PasswordStrengthEvaluator
import com.skal.deadbolt.core.generator.strength.PasswordStrengthReport
import com.skal.deadbolt.core.platform.biometrics.BiometricAvailability
import com.skal.deadbolt.core.platform.storage.DocumentExportResult
import com.skal.deadbolt.core.platform.storage.KeyFileImportResult
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import com.skal.deadbolt.shared.ui.components.ColorCodedSecretText
import com.skal.deadbolt.shared.ui.components.DeadboltTextField
import com.skal.deadbolt.shared.ui.components.ExpandableOptionRow
import com.skal.deadbolt.shared.ui.components.PasswordStrengthPill
import com.skal.deadbolt.shared.ui.components.PlatformBackHandler
import com.skal.deadbolt.shared.ui.components.SecretPasswordField
import com.skal.deadbolt.shared.ui.components.contentEqualsSecret
import com.skal.deadbolt.shared.ui.components.extractSecretChars
import com.skal.deadbolt.shared.ui.components.replaceFromCharArray
import com.skal.deadbolt.shared.ui.components.wipeAndClear
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
import com.skal.deadbolt.shared.ui.theme.DeadboltThemeTokens
import com.skal.deadbolt.shared.ui.theme.DeadboltTypography
import com.skal.deadbolt.shared.ui.theme.deadboltPrimaryButtonColors
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch

@Composable
fun CreateVaultScreen(
    container: DeadboltAppContainer,
    modifier: Modifier = Modifier
) {
    val scope = rememberCoroutineScope()
    val biometricAvailability = remember(container) {
        container.sessionManager.checkBiometricAvailability()
    }
    val biometricsSupported = biometricAvailability == BiometricAvailability.READY

    var vaultName by remember { mutableStateOf("Personal Vault") }
    val masterPasswordState = rememberTextFieldState()
    val confirmPasswordState = rememberTextFieldState()
    var strengthReport by remember { mutableStateOf<PasswordStrengthReport?>(null) }

    var useSecretKey by remember { mutableStateOf(false) }
    var secretKeyBytes by remember { mutableStateOf<SecretBytes?>(null) }
    var formattedSecretKey by remember { mutableStateOf<SecretChars?>(null) }
    var showingEmergencyKitStep by remember { mutableStateOf(false) }
    var savedSecretKeyConfirmed by remember { mutableStateOf(false) }

    var selectedKeyFileName by remember { mutableStateOf<String?>(null) }
    var selectedKeyFileBytes by remember { mutableStateOf<SecretBytes?>(null) }

    var enableBiometrics by remember { mutableStateOf(biometricsSupported) }
    var showAdvancedOptions by remember { mutableStateOf(false) }
    var isCreating by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var statusMessage by remember { mutableStateOf<String?>(null) }

    DisposableEffect(Unit) {
        onDispose {
            masterPasswordState.wipeAndClear()
            confirmPasswordState.wipeAndClear()
            secretKeyBytes?.close()
            secretKeyBytes = null
            formattedSecretKey?.close()
            formattedSecretKey = null
            selectedKeyFileBytes?.close()
            selectedKeyFileBytes = null
        }
    }

    LaunchedEffect(masterPasswordState) {
        snapshotFlow {
            val seq = masterPasswordState.text
            if (seq.isEmpty()) {
                null
            } else {
                val chars = CharArray(seq.length) { idx -> seq[idx] }
                SecretChars.adopt(chars).use { PasswordStrengthEvaluator.evaluate(it) }
            }
        }.collectLatest { report ->
            strengthReport = report
        }
    }

    fun regenerateSecretKey() {
        secretKeyBytes?.close()
        formattedSecretKey?.close()
        val generated = SecretKey128.generate()
        secretKeyBytes = generated
        formattedSecretKey = SecretKey128.format(generated)
        savedSecretKeyConfirmed = false
    }

    fun clearSecretKey() {
        secretKeyBytes?.close()
        secretKeyBytes = null
        formattedSecretKey?.close()
        formattedSecretKey = null
        savedSecretKeyConfirmed = false
    }

    fun submitCreateVault() {
        if (isCreating) return
        val pw = masterPasswordState.extractSecretChars(clearAfter = false)
        if (pw.size == 0) {
            pw.close()
            errorMessage = "Please enter a master password."
            return
        }
        if (!masterPasswordState.contentEqualsSecret(confirmPasswordState)) {
            pw.close()
            errorMessage = "Master passwords do not match."
            return
        }

        errorMessage = null
        statusMessage = null
        isCreating = true

        val secretKeyCopy = secretKeyBytes?.let { SecretBytes.adopt(it.copyBytes()) }
        val keyFileCopy = selectedKeyFileBytes?.let { SecretBytes.adopt(it.copyBytes()) }
        val desiredName = vaultName
        val desiredBiometrics = enableBiometrics && biometricsSupported

        scope.launch {
            val result = container.sessionManager.createVault(
                vaultName = desiredName,
                masterPassword = pw,
                secretKey128 = secretKeyCopy,
                keyFileBytes = keyFileCopy,
                enableBiometrics = desiredBiometrics
            )
            if (result.isSuccess) {
                masterPasswordState.wipeAndClear()
                confirmPasswordState.wipeAndClear()
                clearSecretKey()
                selectedKeyFileBytes?.close()
                selectedKeyFileBytes = null
                selectedKeyFileName = null
            } else {
                errorMessage = result.exceptionOrNull()?.message ?: "Failed to create encrypted vault."
            }
            isCreating = false
        }
    }

    fun proceedFromSetup() {
        if (isCreating) return
        val pw = masterPasswordState.extractSecretChars(clearAfter = false)
        val hasChars = pw.size > 0
        pw.close()
        if (!hasChars) {
            errorMessage = "Please enter a master password."
            return
        }
        if (!masterPasswordState.contentEqualsSecret(confirmPasswordState)) {
            errorMessage = "Master passwords do not match."
            return
        }
        errorMessage = null
        if (useSecretKey) {
            if (secretKeyBytes == null || formattedSecretKey == null) {
                regenerateSecretKey()
            }
            showingEmergencyKitStep = true
        } else {
            submitCreateVault()
        }
    }

    PlatformBackHandler(enabled = showingEmergencyKitStep && !isCreating) {
        showingEmergencyKitStep = false
        savedSecretKeyConfirmed = false
    }

    Scaffold(modifier = modifier.fillMaxSize()) { innerPadding ->
        Box(
            contentAlignment = Alignment.TopCenter,
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 24.dp)
        ) {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(16.dp),
                modifier = Modifier.widthIn(max = 520.dp).fillMaxWidth()
            ) {
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    contentColor = MaterialTheme.colorScheme.primary,
                    shape = CircleShape,
                    modifier = Modifier.size(64.dp)
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(
                            imageVector = DeadboltIcons.Shield,
                            contentDescription = null,
                            modifier = Modifier.size(28.dp)
                        )
                    }
                }

                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = if (showingEmergencyKitStep) {
                            "Save Your 128-bit Secret Key"
                        } else {
                            "Create Your Vault"
                        },
                        style = MaterialTheme.typography.headlineSmall.copy(fontWeight = FontWeight.SemiBold),
                        textAlign = TextAlign.Center
                    )
                    Text(
                        text = "Offline vault \u2022 KDBX 4.1 \u2022 Zero cloud",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center
                    )
                }

                if (!showingEmergencyKitStep) {
                    Card(
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.surfaceContainerLow
                        ),
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            verticalArrangement = Arrangement.spacedBy(14.dp),
                            modifier = Modifier.padding(18.dp)
                        ) {
                            DeadboltTextField(
                                value = vaultName,
                                onValueChange = { vaultName = it },
                                label = "Vault Name",
                                placeholder = "Personal Vault",
                                enabled = !isCreating
                            )

                            SecretPasswordField(
                                state = masterPasswordState,
                                label = "Master Password",
                                placeholder = "Enter a strong passphrase",
                                enabled = !isCreating,
                                imeAction = ImeAction.Next,
                                wipeOnDispose = false
                            )

                            PasswordStrengthPill(report = strengthReport)

                            val mismatch = confirmPasswordState.text.isNotEmpty() &&
                                !masterPasswordState.contentEqualsSecret(confirmPasswordState)

                            SecretPasswordField(
                                state = confirmPasswordState,
                                label = "Confirm Master Password",
                                placeholder = "Re-enter master password",
                                enabled = !isCreating,
                                isError = mismatch,
                                supportingText = if (mismatch) "Passwords do not match" else null,
                                imeAction = ImeAction.Done,
                                onKeyboardSubmit = ::proceedFromSetup,
                                wipeOnDispose = false
                            )

                            FilledTonalButton(
                                onClick = {
                                    container.secretGenerator
                                        .generatePassphrase(GeneratorPresets.MASTER_PASSWORD)
                                        .use { generated ->
                                            val chars = generated.secret.copyChars()
                                            try {
                                                masterPasswordState.replaceFromCharArray(chars)
                                                confirmPasswordState.replaceFromCharArray(chars)
                                            } finally {
                                                chars.fill('\u0000')
                                            }
                                        }
                                },
                                enabled = !isCreating,
                                shape = RoundedCornerShape(14.dp),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Icon(
                                    imageVector = DeadboltIcons.Key,
                                    contentDescription = null,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(Modifier.width(8.dp))
                                Text("Generate 7-Word Diceware Passphrase")
                            }
                        }
                    }

                    Card(
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.surfaceContainerLow
                        ),
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            verticalArrangement = Arrangement.spacedBy(12.dp),
                            modifier = Modifier.padding(18.dp)
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = "Biometric Unlock",
                                        style = MaterialTheme.typography.titleSmall
                                    )
                                    Text(
                                        text = if (biometricsSupported) {
                                            "Bind derived vault key to hardware keystore"
                                        } else {
                                            "Unavailable on this device"
                                        },
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                Switch(
                                    checked = enableBiometrics && biometricsSupported,
                                    onCheckedChange = { enableBiometrics = it },
                                    enabled = biometricsSupported && !isCreating
                                )
                            }

                            ExpandableOptionRow(
                                title = "Advanced Protection",
                                subtitle = if (!showAdvancedOptions && (useSecretKey || selectedKeyFileBytes != null)) {
                                    buildList {
                                        if (useSecretKey) add("128-bit Secret Key")
                                        if (selectedKeyFileName != null) add(selectedKeyFileName!!)
                                    }.joinToString(" \u2022 ")
                                } else {
                                    "Optional 128-bit Secret Key or Key File"
                                },
                                leadingIcon = DeadboltIcons.Key,
                                expanded = showAdvancedOptions,
                                onToggle = { showAdvancedOptions = !showAdvancedOptions },
                                enabled = !isCreating
                            )

                            AnimatedVisibility(visible = showAdvancedOptions) {
                                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                text = "128-bit Emergency Secret Key",
                                                style = MaterialTheme.typography.titleSmall
                                            )
                                            Text(
                                                text = "Extra offline defense-in-depth factor (DB1-...)",
                                                style = MaterialTheme.typography.bodySmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                        Switch(
                                            checked = useSecretKey,
                                            onCheckedChange = { enabled ->
                                                useSecretKey = enabled
                                                if (enabled) regenerateSecretKey() else clearSecretKey()
                                            },
                                            enabled = !isCreating
                                        )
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
                                                            selectedKeyFileBytes?.close()
                                                            selectedKeyFileBytes = res.keyFileBytes
                                                            selectedKeyFileName = res.displayName
                                                            errorMessage = null
                                                        }
                                                        is KeyFileImportResult.FileTooLarge -> {
                                                            errorMessage = "Key file exceeds ${res.maxBytes / 1024} KiB limit."
                                                        }
                                                        is KeyFileImportResult.Error -> {
                                                            errorMessage = res.message
                                                        }
                                                        KeyFileImportResult.Cancelled -> Unit
                                                    }
                                                }
                                            },
                                            enabled = !isCreating,
                                            shape = RoundedCornerShape(14.dp),
                                            modifier = Modifier.weight(1f)
                                        ) {
                                            Text(
                                                selectedKeyFileName?.let { "Key File: $it" }
                                                    ?: "Attach Optional Key File"
                                            )
                                        }

                                        if (selectedKeyFileBytes != null) {
                                            TextButton(
                                                onClick = {
                                                    selectedKeyFileBytes?.close()
                                                    selectedKeyFileBytes = null
                                                    selectedKeyFileName = null
                                                },
                                                enabled = !isCreating
                                            ) {
                                                Text("Clear")
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if (errorMessage != null) {
                        val secColors = DeadboltThemeTokens.securityColors
                        Surface(
                            color = secColors.dangerContainer,
                            contentColor = secColors.onDangerContainer,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = errorMessage.orEmpty(),
                                style = MaterialTheme.typography.bodySmall,
                                modifier = Modifier.padding(14.dp)
                            )
                        }
                    }

                    Button(
                        onClick = ::proceedFromSetup,
                        enabled = !isCreating && masterPasswordState.text.isNotEmpty() &&
                            masterPasswordState.contentEqualsSecret(confirmPasswordState),
                        colors = deadboltPrimaryButtonColors(),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth().height(52.dp)
                    ) {
                        if (isCreating) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(20.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary
                            )
                            Spacer(Modifier.width(10.dp))
                            Text("Deriving Key & Encrypting Vault...")
                        } else {
                            Text(
                                if (useSecretKey) "Continue to Emergency Kit"
                                else "Create Encrypted Vault"
                            )
                        }
                    }

                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                    OutlinedButton(
                        onClick = {
                            if (isCreating) return@OutlinedButton
                            isCreating = true
                            errorMessage = null
                            scope.launch {
                                val res = container.sessionManager.importInitialVaultViaSaf()
                                isCreating = false
                                res.onFailure { err ->
                                    if (err.message != "Import cancelled.") {
                                        errorMessage = err.message ?: "Failed to import vault."
                                    }
                                }
                            }
                        },
                        enabled = !isCreating,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth().height(48.dp)
                    ) {
                        Icon(
                            imageVector = DeadboltIcons.UploadFile,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text("Import Existing .kdbx Backup")
                    }
                } else {
                    val secColors = DeadboltThemeTokens.securityColors
                    val currentFormattedKey = formattedSecretKey
                    Text(
                        text = "Record this Secret Key offline or print your Emergency Kit PDF before continuing. You will need both your Master Password and this Secret Key to restore on a new device.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    if (currentFormattedKey != null && !currentFormattedKey.isDestroyed) {
                        Surface(
                            color = MaterialTheme.colorScheme.surfaceContainerLow,
                            shape = RoundedCornerShape(16.dp),
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                verticalArrangement = Arrangement.spacedBy(10.dp),
                                modifier = Modifier.padding(16.dp)
                            ) {
                                Text(
                                    text = "128-BIT SECRET KEY (CROCKFORD BASE32)",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                ColorCodedSecretText(
                                    secret = currentFormattedKey,
                                    revealed = true,
                                    separator = '-',
                                    style = DeadboltTypography.secretKeyMonospace
                                )
                                Text(
                                    text = "The Emergency Kit PDF includes this Secret Key \u2014 it NEVER includes your Master Password.",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = secColors.warningAccent
                                )
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    TextButton(
                                        onClick = {
                                            container.secureClipboard.copySecret(
                                                label = "Secret Key",
                                                secret = currentFormattedKey
                                            )
                                        },
                                        enabled = !isCreating
                                    ) {
                                        Icon(
                                            imageVector = DeadboltIcons.ContentCopy,
                                            contentDescription = null,
                                            modifier = Modifier.size(16.dp)
                                        )
                                        Spacer(Modifier.width(6.dp))
                                        Text("Copy Secret Key")
                                    }
                                    TextButton(
                                        onClick = ::regenerateSecretKey,
                                        enabled = !isCreating
                                    ) {
                                        Text("Regenerate")
                                    }
                                }
                            }
                        }
                    }

                    OutlinedButton(
                        onClick = {
                            if (isCreating) return@OutlinedButton
                            scope.launch {
                                statusMessage = null
                                errorMessage = null
                                when (
                                    val res = container.sessionManager.exportEmergencyKitPdf(
                                        vaultName = vaultName,
                                        secretKeyFormatted = formattedSecretKey
                                    )
                                ) {
                                    is DocumentExportResult.Success ->
                                        statusMessage = "Saved Emergency Kit PDF: ${res.displayName}"
                                    DocumentExportResult.Cancelled -> Unit
                                    is DocumentExportResult.Error ->
                                        errorMessage = res.message
                                }
                            }
                        },
                        enabled = !isCreating,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth().height(48.dp)
                    ) {
                        Icon(
                            imageVector = DeadboltIcons.Download,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text("Export Printable Emergency Kit PDF")
                    }

                    if (statusMessage != null) {
                        Surface(
                            color = secColors.verifiedContainer,
                            contentColor = secColors.onVerifiedContainer,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = statusMessage.orEmpty(),
                                style = MaterialTheme.typography.bodySmall,
                                modifier = Modifier.padding(12.dp)
                            )
                        }
                    }

                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Checkbox(
                            checked = savedSecretKeyConfirmed,
                            onCheckedChange = { savedSecretKeyConfirmed = it },
                            enabled = !isCreating
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = "I have securely recorded my Secret Key offline.",
                            style = MaterialTheme.typography.bodyMedium
                        )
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
                                modifier = Modifier.padding(14.dp)
                            )
                        }
                    }

                    Row(
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        OutlinedButton(
                            onClick = {
                                showingEmergencyKitStep = false
                                savedSecretKeyConfirmed = false
                            },
                            enabled = !isCreating,
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier.weight(1f).height(50.dp)
                        ) {
                            Text("Back")
                        }
                        Button(
                            onClick = ::submitCreateVault,
                            enabled = savedSecretKeyConfirmed && !isCreating,
                            colors = deadboltPrimaryButtonColors(),
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier.weight(1.6f).height(50.dp)
                        ) {
                            if (isCreating) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(20.dp),
                                    strokeWidth = 2.dp,
                                    color = MaterialTheme.colorScheme.onPrimary
                                )
                                Spacer(Modifier.width(8.dp))
                                Text("Encrypting...")
                            } else {
                                Text("Create Encrypted Vault")
                            }
                        }
                    }
                }
            }
        }
    }
}
