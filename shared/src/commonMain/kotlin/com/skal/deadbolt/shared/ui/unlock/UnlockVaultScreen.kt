package com.skal.deadbolt.shared.ui.unlock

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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.input.rememberTextFieldState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.skal.deadbolt.core.crypto.envelope.SecretKey128
import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.platform.biometrics.BiometricAvailability
import com.skal.deadbolt.core.platform.storage.KeyFileImportResult
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import com.skal.deadbolt.shared.session.UnlockOutcome
import com.skal.deadbolt.shared.session.VaultSessionState
import com.skal.deadbolt.shared.ui.components.DisplayFormatting
import com.skal.deadbolt.shared.ui.components.ExpandableOptionRow
import com.skal.deadbolt.shared.ui.components.SecretPasswordField
import com.skal.deadbolt.shared.ui.components.extractSecretChars
import com.skal.deadbolt.shared.ui.components.wipeAndClear
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
import com.skal.deadbolt.shared.ui.theme.DeadboltThemeTokens
import com.skal.deadbolt.shared.ui.theme.deadboltPrimaryButtonColors
import kotlinx.coroutines.launch

@Composable
fun UnlockVaultScreen(
    container: DeadboltAppContainer,
    lockedState: VaultSessionState.Locked,
    modifier: Modifier = Modifier
) {
    val scope = rememberCoroutineScope()

    val masterPasswordState = rememberTextFieldState()
    val secretKeyState = rememberTextFieldState()
    var showAdvancedFactors by remember { mutableStateOf(false) }

    var selectedKeyFileName by remember { mutableStateOf<String?>(null) }
    var selectedKeyFileBytes by remember { mutableStateOf<SecretBytes?>(null) }

    var isUnlocking by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }

    DisposableEffect(Unit) {
        onDispose {
            masterPasswordState.wipeAndClear()
            secretKeyState.wipeAndClear()
            selectedKeyFileBytes?.close()
            selectedKeyFileBytes = null
        }
    }

    fun handleOutcome(outcome: UnlockOutcome) {
        errorMessage = when (outcome) {
            UnlockOutcome.Success -> null
            UnlockOutcome.Cancelled -> null
            UnlockOutcome.WrongCredentials ->
                "Incorrect Master Password, Secret Key, or Key File."
            is UnlockOutcome.CorruptedVault ->
                outcome.message
            UnlockOutcome.BiometricInvalidated ->
                "Biometric enrollment changed. Unlock with your Master Password to re-enable."
            is UnlockOutcome.BiometricLockout ->
                if (outcome.permanent) {
                    "Biometrics permanently locked. Unlock with your Master Password."
                } else {
                    "Too many biometric attempts. Try again shortly or use Master Password."
                }
            is UnlockOutcome.UnexpectedError ->
                outcome.message
        }
    }

    fun submitCredentialsUnlock() {
        if (isUnlocking) return

        val parsedSecretKey: SecretBytes? = if (secretKeyState.text.any { !it.isWhitespace() }) {
            val skChars = secretKeyState.extractSecretChars(clearAfter = false)
            try {
                SecretKey128.parse(skChars)
            } catch (e: IllegalArgumentException) {
                errorMessage = e.message ?: "Invalid 128-bit Secret Key format."
                return
            } finally {
                skChars.close()
            }
        } else {
            null
        }

        val pwChars = if (masterPasswordState.text.isNotEmpty()) {
            masterPasswordState.extractSecretChars(clearAfter = false)
        } else {
            null
        }
        val keyFileCopy = selectedKeyFileBytes?.let { SecretBytes.adopt(it.copyBytes()) }

        if (pwChars == null && parsedSecretKey == null && keyFileCopy == null) {
            errorMessage = "Enter your Master Password or attach a Key File."
            return
        }

        errorMessage = null
        isUnlocking = true
        masterPasswordState.wipeAndClear()

        scope.launch {
            val outcome = container.sessionManager.unlockWithCredentials(
                masterPassword = pwChars,
                secretKey128 = parsedSecretKey,
                keyFileBytes = keyFileCopy
            )
            isUnlocking = false
            if (outcome is UnlockOutcome.Success) {
                secretKeyState.wipeAndClear()
                selectedKeyFileBytes?.close()
                selectedKeyFileBytes = null
                selectedKeyFileName = null
            }
            handleOutcome(outcome)
        }
    }

    fun submitBiometricUnlock() {
        if (isUnlocking) return
        errorMessage = null
        isUnlocking = true
        scope.launch {
            val outcome = container.sessionManager.unlockWithBiometrics()
            isUnlocking = false
            handleOutcome(outcome)
        }
    }

    val biometricReady = lockedState.hasBiometricBlob &&
        lockedState.biometricAvailability == BiometricAvailability.READY

    Scaffold(modifier = modifier.fillMaxSize()) { innerPadding ->
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .safeDrawingPadding()
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 24.dp, vertical = 28.dp)
        ) {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(16.dp),
                modifier = Modifier.widthIn(max = 440.dp).fillMaxWidth()
            ) {
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    contentColor = MaterialTheme.colorScheme.primary,
                    shape = CircleShape,
                    modifier = Modifier.size(64.dp)
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(
                            imageVector = DeadboltIcons.Lock,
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
                        text = lockedState.vaultName ?: "Deadbolt",
                        style = MaterialTheme.typography.headlineSmall.copy(fontWeight = FontWeight.SemiBold),
                        color = MaterialTheme.colorScheme.onSurface,
                        textAlign = TextAlign.Center
                    )
                    Text(
                        text = DisplayFormatting.formatOfflineCaption(lockedState.hardwareTier),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center
                    )
                }

                if (lockedState.biometricInvalidatedNotice) {
                    val secColors = DeadboltThemeTokens.securityColors
                    Surface(
                        color = secColors.warningContainer,
                        contentColor = secColors.onWarningContainer,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = "Device biometrics changed, so hardware biometric unlock was reset for your security. Unlock with your Master Password.",
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(14.dp)
                        )
                    }
                }

                if (biometricReady) {
                    Spacer(Modifier.height(4.dp))
                    Button(
                        onClick = ::submitBiometricUnlock,
                        enabled = !isUnlocking,
                        colors = deadboltPrimaryButtonColors(),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth().height(52.dp)
                    ) {
                        Icon(
                            imageVector = DeadboltIcons.Biometric,
                            contentDescription = null,
                            modifier = Modifier.size(20.dp)
                        )
                        Spacer(Modifier.width(10.dp))
                        Text("Unlock with Biometrics")
                    }

                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)
                    ) {
                        HorizontalDivider(
                            modifier = Modifier.weight(1f),
                            color = MaterialTheme.colorScheme.outlineVariant
                        )
                        Text(
                            text = "or use master password",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        HorizontalDivider(
                            modifier = Modifier.weight(1f),
                            color = MaterialTheme.colorScheme.outlineVariant
                        )
                    }
                } else {
                    Spacer(Modifier.height(4.dp))
                }

                Column(
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    SecretPasswordField(
                        state = masterPasswordState,
                        label = "Master Password",
                        placeholder = "Enter master password",
                        enabled = !isUnlocking,
                        imeAction = ImeAction.Done,
                        onKeyboardSubmit = ::submitCredentialsUnlock,
                        wipeOnDispose = false
                    )

                    ExpandableOptionRow(
                        title = "Secret Key or Key File",
                        subtitle = if (!showAdvancedFactors && (secretKeyState.text.isNotEmpty() || selectedKeyFileBytes != null)) {
                            buildList {
                                if (secretKeyState.text.isNotEmpty()) add("Secret Key entered")
                                if (selectedKeyFileName != null) add(selectedKeyFileName!!)
                            }.joinToString(" \u2022 ")
                        } else {
                            null
                        },
                        leadingIcon = DeadboltIcons.Key,
                        expanded = showAdvancedFactors,
                        onToggle = { showAdvancedFactors = !showAdvancedFactors },
                        enabled = !isUnlocking
                    )

                    AnimatedVisibility(visible = showAdvancedFactors) {
                        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            SecretPasswordField(
                                state = secretKeyState,
                                label = "128-bit Secret Key (Optional)",
                                placeholder = "DB1-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX",
                                enabled = !isUnlocking,
                                imeAction = ImeAction.Done,
                                onKeyboardSubmit = ::submitCredentialsUnlock,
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
                                    enabled = !isUnlocking,
                                    shape = RoundedCornerShape(14.dp),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text(
                                        selectedKeyFileName?.let { "Key File: $it" }
                                            ?: "Select Key File"
                                    )
                                }

                                if (selectedKeyFileBytes != null) {
                                    TextButton(
                                        onClick = {
                                            selectedKeyFileBytes?.close()
                                            selectedKeyFileBytes = null
                                            selectedKeyFileName = null
                                        },
                                        enabled = !isUnlocking
                                    ) {
                                        Text("Clear")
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
                                modifier = Modifier.padding(12.dp)
                            )
                        }
                    }

                    Button(
                        onClick = ::submitCredentialsUnlock,
                        enabled = !isUnlocking,
                        colors = deadboltPrimaryButtonColors(),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth().height(52.dp)
                    ) {
                        if (isUnlocking) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(20.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary
                            )
                            Spacer(Modifier.width(10.dp))
                            Text("Decrypting Vault...")
                        } else {
                            Text("Unlock Vault")
                        }
                    }
                }
            }
        }
    }
}
