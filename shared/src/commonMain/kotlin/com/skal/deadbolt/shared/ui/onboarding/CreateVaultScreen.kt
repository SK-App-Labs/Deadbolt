package com.skal.deadbolt.shared.ui.onboarding

import androidx.compose.animation.AnimatedVisibility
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
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import com.skal.deadbolt.core.crypto.envelope.SecretKey128
import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.generator.GeneratorPresets
import com.skal.deadbolt.core.generator.strength.PasswordStrengthEvaluator
import com.skal.deadbolt.core.generator.strength.StrengthTier
import com.skal.deadbolt.core.platform.biometrics.BiometricAvailability
import com.skal.deadbolt.core.platform.storage.KeyFileImportResult
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import com.skal.deadbolt.shared.ui.components.ColorCodedSecretText
import com.skal.deadbolt.shared.ui.components.SecretPasswordField
import com.skal.deadbolt.shared.ui.components.ZeroNetworkBadge
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
import com.skal.deadbolt.shared.ui.theme.DeadboltThemeTokens
import com.skal.deadbolt.shared.ui.theme.DeadboltTypography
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
    var masterPassword by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }

    var useSecretKey by remember { mutableStateOf(false) }
    var secretKeyBytes by remember { mutableStateOf<SecretBytes?>(null) }
    var formattedSecretKey by remember { mutableStateOf<SecretChars?>(null) }

    var selectedKeyFileName by remember { mutableStateOf<String?>(null) }
    var selectedKeyFileBytes by remember { mutableStateOf<SecretBytes?>(null) }

    var enableBiometrics by remember { mutableStateOf(biometricsSupported) }
    var showAdvancedOptions by remember { mutableStateOf(false) }
    var isCreating by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }

    val strengthReport = remember(masterPassword) {
        if (masterPassword.isEmpty()) {
            null
        } else {
            SecretChars.adopt(masterPassword.toCharArray()).use { sc ->
                PasswordStrengthEvaluator.evaluate(sc)
            }
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            masterPassword = ""
            confirmPassword = ""
            secretKeyBytes?.close()
            secretKeyBytes = null
            formattedSecretKey?.close()
            formattedSecretKey = null
            selectedKeyFileBytes?.close()
            selectedKeyFileBytes = null
        }
    }

    fun regenerateSecretKey() {
        secretKeyBytes?.close()
        formattedSecretKey?.close()
        val generated = SecretKey128.generate()
        secretKeyBytes = generated
        formattedSecretKey = SecretKey128.format(generated)
    }

    fun clearSecretKey() {
        secretKeyBytes?.close()
        secretKeyBytes = null
        formattedSecretKey?.close()
        formattedSecretKey = null
    }

    fun submitCreateVault() {
        if (isCreating) return
        if (masterPassword.isBlank()) {
            errorMessage = "Please enter a master password."
            return
        }
        if (masterPassword != confirmPassword) {
            errorMessage = "Master passwords do not match."
            return
        }

        errorMessage = null
        isCreating = true

        val passwordSecret = SecretChars.adopt(masterPassword.toCharArray())
        val secretKeyCopy = secretKeyBytes?.let { SecretBytes.adopt(it.copyBytes()) }
        val keyFileCopy = selectedKeyFileBytes?.let { SecretBytes.adopt(it.copyBytes()) }
        val desiredName = vaultName
        val desiredBiometrics = enableBiometrics && biometricsSupported

        masterPassword = ""
        confirmPassword = ""

        scope.launch {
            val result = container.sessionManager.createVault(
                vaultName = desiredName,
                masterPassword = passwordSecret,
                secretKey128 = secretKeyCopy,
                keyFileBytes = keyFileCopy,
                enableBiometrics = desiredBiometrics
            )
            isCreating = false
            result.onSuccess {
                clearSecretKey()
                selectedKeyFileBytes?.close()
                selectedKeyFileBytes = null
                selectedKeyFileName = null
            }.onFailure { err ->
                errorMessage = err.message ?: "Failed to create encrypted vault."
            }
        }
    }

    Scaffold(modifier = modifier.fillMaxSize()) { innerPadding ->
        Box(
            contentAlignment = Alignment.TopCenter,
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .safeDrawingPadding()
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 24.dp)
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(16.dp),
                modifier = Modifier.widthIn(max = 560.dp).fillMaxWidth()
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Surface(
                        color = MaterialTheme.colorScheme.primaryContainer,
                        contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Icon(
                            imageVector = DeadboltIcons.Shield,
                            contentDescription = null,
                            modifier = Modifier.padding(12.dp).size(28.dp)
                        )
                    }
                    Column {
                        Text(
                            text = "Create Your Deadbolt Vault",
                            style = MaterialTheme.typography.headlineSmall
                        )
                        Text(
                            text = "KDBX 4.1 • Argon2id • Zero Cloud",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                ZeroNetworkBadge()

                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.surface
                    ),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        verticalArrangement = Arrangement.spacedBy(14.dp),
                        modifier = Modifier.padding(20.dp)
                    ) {
                        OutlinedTextField(
                            value = vaultName,
                            onValueChange = { vaultName = it },
                            label = { Text("Vault Name") },
                            singleLine = true,
                            enabled = !isCreating,
                            modifier = Modifier.fillMaxWidth()
                        )

                        SecretPasswordField(
                            value = masterPassword,
                            onValueChange = { masterPassword = it },
                            label = "Master Password",
                            enabled = !isCreating,
                            imeAction = ImeAction.Next
                        )

                        if (strengthReport != null) {
                            val secColors = DeadboltThemeTokens.securityColors
                            val (label, bg, fg) = when (strengthReport.tier) {
                                StrengthTier.VERY_WEAK, StrengthTier.WEAK ->
                                    Triple("Strength: ${strengthReport.tier.name.replace('_', ' ')}", secColors.dangerContainer, secColors.onDangerContainer)
                                StrengthTier.FAIR ->
                                    Triple("Strength: FAIR (${strengthReport.estimatedEntropyBits.toInt()} bits)", secColors.warningContainer, secColors.onWarningContainer)
                                StrengthTier.STRONG, StrengthTier.VERY_STRONG ->
                                    Triple("Strength: ${strengthReport.tier.name.replace('_', ' ')} (${strengthReport.estimatedEntropyBits.toInt()} bits)", secColors.verifiedContainer, secColors.onVerifiedContainer)
                            }
                            Surface(
                                color = bg,
                                contentColor = fg,
                                shape = RoundedCornerShape(8.dp)
                            ) {
                                Text(
                                    text = label,
                                    style = MaterialTheme.typography.labelMedium,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
                                )
                            }
                        }

                        SecretPasswordField(
                            value = confirmPassword,
                            onValueChange = { confirmPassword = it },
                            label = "Confirm Master Password",
                            enabled = !isCreating,
                            isError = confirmPassword.isNotEmpty() && confirmPassword != masterPassword,
                            supportingText = if (confirmPassword.isNotEmpty() && confirmPassword != masterPassword) {
                                "Passwords do not match"
                            } else {
                                null
                            },
                            imeAction = ImeAction.Done,
                            onDone = ::submitCreateVault
                        )

                        OutlinedButton(
                            onClick = {
                                container.secretGenerator
                                    .generatePassphrase(GeneratorPresets.MASTER_PASSWORD)
                                    .use { generated ->
                                        val chars = generated.secret.copyChars()
                                        try {
                                            val passphrase = chars.concatToString()
                                            masterPassword = passphrase
                                            confirmPassword = passphrase
                                        } finally {
                                            chars.fill('\u0000')
                                        }
                                    }
                            },
                            enabled = !isCreating,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(
                                imageVector = DeadboltIcons.Key,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(8.dp))
                            Text("Generate 7-Word Diceware Master Password")
                        }
                    }
                }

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
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Biometric Unlock",
                                    style = MaterialTheme.typography.titleMedium
                                )
                                Text(
                                    text = if (biometricsSupported) {
                                        "Bind derived vault key to hardware keystore"
                                    } else {
                                        "Unavailable on this device ($biometricAvailability)"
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

                        TextButton(
                            onClick = { showAdvancedOptions = !showAdvancedOptions },
                            enabled = !isCreating
                        ) {
                            Text(
                                if (showAdvancedOptions) {
                                    "Hide Additional Key Factors"
                                } else {
                                    "Add Optional Secret Key or Key File"
                                }
                            )
                        }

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

                                val currentFormattedKey = formattedSecretKey
                                if (useSecretKey && currentFormattedKey != null && !currentFormattedKey.isDestroyed) {
                                    Surface(
                                        color = MaterialTheme.colorScheme.surfaceVariant,
                                        shape = RoundedCornerShape(12.dp),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Column(
                                            verticalArrangement = Arrangement.spacedBy(8.dp),
                                            modifier = Modifier.padding(12.dp)
                                        ) {
                                            Text(
                                                text = "Save this Secret Key offline before continuing:",
                                                style = MaterialTheme.typography.labelMedium
                                            )
                                            ColorCodedSecretText(
                                                secret = currentFormattedKey,
                                                revealed = true,
                                                separator = '-',
                                                style = DeadboltTypography.secretKeyMonospace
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
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.padding(14.dp)
                        )
                    }
                }

                Button(
                    onClick = ::submitCreateVault,
                    enabled = !isCreating && masterPassword.isNotBlank() && masterPassword == confirmPassword,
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
                        Text("Create Encrypted Vault")
                    }
                }
            }
        }
    }
}
