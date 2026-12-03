package com.skal.deadbolt.shared.session

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.platform.biometrics.BiometricBlobStore
import com.skal.deadbolt.core.platform.biometrics.BiometricPromptSpec
import com.skal.deadbolt.core.platform.biometrics.BiometricResult
import com.skal.deadbolt.core.platform.biometrics.HardwareBiometricManager
import com.skal.deadbolt.core.platform.biometrics.HardwareSecurityTier
import com.skal.deadbolt.core.platform.clipboard.SecureClipboard
import com.skal.deadbolt.core.platform.emergency.EmergencyKitData
import com.skal.deadbolt.core.platform.emergency.EmergencyKitPdfExporter
import com.skal.deadbolt.core.platform.security.AutoLockController
import com.skal.deadbolt.core.platform.security.LockReason
import com.skal.deadbolt.core.platform.storage.BackupFileNaming
import com.skal.deadbolt.core.platform.storage.BackupStateTracker
import com.skal.deadbolt.core.platform.storage.DocumentExportResult
import com.skal.deadbolt.core.platform.storage.DocumentImportResult
import com.skal.deadbolt.core.platform.storage.KeyFileImportResult
import com.skal.deadbolt.core.platform.storage.VaultDocumentBridge
import com.skal.deadbolt.core.vault.VaultAuthenticationException
import com.skal.deadbolt.core.vault.VaultCorruptionException
import com.skal.deadbolt.core.vault.VaultFormatException
import com.skal.deadbolt.core.vault.kdbx.KdbxCodec
import com.skal.deadbolt.core.vault.kdbx.KdbxWriteOptions
import com.skal.deadbolt.core.vault.kdbx.VaultCredentials
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.storage.AtomicFileStorage
import com.skal.deadbolt.shared.currentEpochSeconds
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Single source of truth for the active local `deadbolt.kdbx` vault session.
 *
 * Security invariants:
 * - Decrypted [Vault] and derived 32-byte composite key [SecretBytes] are held privately behind
 *   [sessionMutex] and NEVER exposed inside [StateFlow] UI state.
 * - Any [AutoLockController] lock event or manual [lockNow] immediately calls `Vault.close()`,
 *   `SecretBytes.close()`, and `SecureClipboard.clearNow()`.
 * - StrongBox/TEE biometrics wrap ONLY the derived 32-byte composite key, never raw passwords.
 */
class VaultSessionManager(
    private val vaultStorage: AtomicFileStorage,
    private val codec: KdbxCodec,
    private val biometricManager: HardwareBiometricManager,
    private val biometricBlobStore: BiometricBlobStore,
    private val documentBridge: VaultDocumentBridge,
    private val emergencyKitPdfExporter: EmergencyKitPdfExporter,
    private val backupStateTracker: BackupStateTracker,
    private val secureClipboard: SecureClipboard,
    private val autoLockController: AutoLockController,
    private val scope: CoroutineScope,
    private val cryptoDispatcher: CoroutineDispatcher = Dispatchers.Default,
    private val writeOptions: KdbxWriteOptions = KdbxWriteOptions(),
    private val clockEpochSeconds: () -> Long = ::currentEpochSeconds
) {
    private val sessionMutex = Mutex()

    private var activeVault: Vault? = null
    private var activeCompositeKey: SecretBytes? = null
    private var activeHardwareTier: HardwareSecurityTier? = null

    private val _state = MutableStateFlow<VaultSessionState>(VaultSessionState.Initializing)
    val state: StateFlow<VaultSessionState> = _state.asStateFlow()

    init {
        initialize()

        scope.launch {
            autoLockController.lockEvents.collect { reason ->
                performLockAndWipe(reason, biometricInvalidated = (reason == LockReason.BIOMETRIC_INVALIDATED))
            }
        }

        scope.launch {
            backupStateTracker.state.collect { backupState ->
                sessionMutex.withLock {
                    val current = _state.value
                    if (current is VaultSessionState.Unlocked) {
                        _state.value = current.copy(backupState = backupState)
                    }
                }
            }
        }
    }

    fun initialize() {
        val vaultExists = vaultStorage.exists()
        _state.value = if (!vaultExists) {
            VaultSessionState.NeedsOnboarding
        } else {
            buildLockedState(lastLockReason = null, biometricInvalidatedNotice = false)
        }
    }

    fun checkBiometricAvailability() = biometricManager.checkAvailability()

    /**
     * Creates a new KDBX 4.1 vault, saves it atomically, optionally binds the derived 32-byte
     * composite key to hardware biometrics, and transitions to [VaultSessionState.Unlocked].
     *
     * Always wipes [masterPassword], [secretKey128], and [keyFileBytes] in `finally`.
     */
    suspend fun createVault(
        vaultName: String,
        masterPassword: SecretChars,
        secretKey128: SecretBytes? = null,
        keyFileBytes: SecretBytes? = null,
        enableBiometrics: Boolean = false
    ): Result<Unit> {
        var derivedCompositeKey: SecretBytes? = null
        var createdVault: Vault? = null

        try {
            val cleanName = vaultName.trim().ifEmpty { "Personal Vault" }
            val now = clockEpochSeconds()

            val (vault, compositeKey) = withContext(cryptoDispatcher) {
                VaultCredentials(
                    masterPassword = SecretChars.adopt(masterPassword.copyChars()),
                    keyFileRawBytes = keyFileBytes?.let { SecretBytes.adopt(it.copyBytes()) },
                    secretKey128 = secretKey128?.let { SecretBytes.adopt(it.copyBytes()) }
                ).use { rawCreds ->
                    val derived = rawCreds.composeCompositeKey()
                    try {
                        val v = Vault.createEmpty(
                            databaseName = cleanName,
                            nowEpochSeconds = now
                        )
                        try {
                            VaultCredentials.fromCompositeKey(derived).use { compositeCreds ->
                                val kdbxBytes = codec.write(v, compositeCreds, writeOptions)
                                vaultStorage.writeAtomically(kdbxBytes) { written ->
                                    codec.verifyContainerIntegrity(written, compositeCreds)
                                }
                            }
                            v to derived
                        } catch (t: Throwable) {
                            v.close()
                            throw t
                        }
                    } catch (t: Throwable) {
                        derived.close()
                        throw t
                    }
                }
            }
            createdVault = vault
            derivedCompositeKey = compositeKey

            var tier: HardwareSecurityTier? = null
            if (enableBiometrics) {
                val prompt = BiometricPromptSpec(
                    title = "Enable Biometric Unlock",
                    subtitle = "Bind vault key to device security hardware"
                )
                val wrapResult = autoLockController.withSystemDialogExemption {
                    biometricManager.wrapDekWithBiometrics(compositeKey, prompt)
                }
                if (wrapResult is BiometricResult.Success) {
                    tier = wrapResult.value.tier
                }
            }

            backupStateTracker.reset()
            backupStateTracker.recordVaultMutation()

            sessionMutex.withLock {
                wipeActiveSecretsLocked()
                activeVault = vault
                activeCompositeKey = compositeKey
                activeHardwareTier = tier
                createdVault = null
                derivedCompositeKey = null
                autoLockController.setVaultUnlocked(true)
                _state.value = VaultSessionState.Unlocked(
                    vaultSnapshot = VaultUiSummary.fromVault(vault),
                    backupState = backupStateTracker.state.value,
                    hardwareTier = tier
                )
            }
            return Result.success(Unit)
        } catch (t: Throwable) {
            createdVault?.close()
            derivedCompositeKey?.close()
            return Result.failure(t)
        } finally {
            masterPassword.close()
            secretKey128?.close()
            keyFileBytes?.close()
        }
    }

    /**
     * Imports an existing `.kdbx` vault during onboarding via SAF / DocumentPicker,
     * validates its KDBX 4.x header structure before committing atomically to private storage,
     * and transitions to [VaultSessionState.Locked] for credential unlock.
     */
    suspend fun importInitialVaultViaSaf(): Result<String> {
        val importRes = autoLockController.withSystemDialogExemption {
            documentBridge.importEncryptedVault()
        }
        return when (importRes) {
            is DocumentImportResult.Success -> {
                val bytes = importRes.bytes
                try {
                    sessionMutex.withLock {
                        if (_state.value !is VaultSessionState.NeedsOnboarding) {
                            return Result.failure(
                                IllegalStateException("A local vault already exists. Use Diff & Merge to import.")
                            )
                        }
                        withContext(cryptoDispatcher) {
                            codec.inspectHeader(bytes)
                            vaultStorage.writeAtomically(bytes) { written ->
                                codec.inspectHeader(written)
                            }
                        }
                        biometricBlobStore.clear()
                        backupStateTracker.reset()
                        wipeActiveSecretsLocked()
                        autoLockController.setVaultUnlocked(false)
                        _state.value = buildLockedState(
                            lastLockReason = null,
                            biometricInvalidatedNotice = false
                        )
                    }
                    Result.success(importRes.displayName)
                } catch (t: Throwable) {
                    Result.failure(
                        IllegalArgumentException(t.message ?: "Selected file is not a valid KDBX 4 vault.")
                    )
                } finally {
                    bytes.fill(0)
                }
            }

            is DocumentImportResult.Cancelled ->
                Result.failure(IllegalStateException("Import cancelled."))

            is DocumentImportResult.FileTooLarge ->
                Result.failure(IllegalArgumentException("Vault file exceeds ${importRes.maxBytes / (1024 * 1024)} MiB limit."))

            is DocumentImportResult.Error ->
                Result.failure(IllegalStateException(importRes.message))
        }
    }

    /**
     * Exports a single-page printable Emergency Kit PDF via SAF / DocumentPicker.
     * Enforces [EmergencyKitData]'s invariant: Master Password is NEVER included.
     */
    suspend fun exportEmergencyKitPdf(
        vaultName: String,
        secretKeyFormatted: SecretChars?
    ): DocumentExportResult {
        val now = clockEpochSeconds()
        val suggestedName = BackupFileNaming.formatEmergencyKitFileName(now)
        val kdfSummary = "Argon2id (${writeOptions.kdfParams.memoryKiB / 1024} MiB, " +
            "${writeOptions.kdfParams.iterations} iter, ${writeOptions.kdfParams.parallelism} lane) \u2022 KDBX 4.1"
        val kitData = EmergencyKitData(
            vaultName = vaultName.trim().ifEmpty { "Personal Vault" },
            generatedDateIso = formatIsoDateFromFileName(suggestedName),
            kdfSummary = kdfSummary,
            secretKeyFormatted = secretKeyFormatted?.let { SecretChars.adopt(it.copyChars()) }
        )
        return kitData.use { data ->
            autoLockController.withSystemDialogExemption {
                emergencyKitPdfExporter.exportPdf(data, suggestedName)
            }
        }
    }

    /**
     * Unlocks the local KDBX 4.1 vault using raw credentials on [cryptoDispatcher].
     * Always wipes [masterPassword], [secretKey128], and [keyFileBytes] in `finally`.
     */
    suspend fun unlockWithCredentials(
        masterPassword: SecretChars?,
        secretKey128: SecretBytes? = null,
        keyFileBytes: SecretBytes? = null
    ): UnlockOutcome {
        var derivedCompositeKey: SecretBytes? = null
        var openedVault: Vault? = null

        try {
            if (masterPassword == null && secretKey128 == null && keyFileBytes == null) {
                return UnlockOutcome.WrongCredentials
            }

            val (vault, compositeKey) = withContext(cryptoDispatcher) {
                VaultCredentials(
                    masterPassword = masterPassword?.let { SecretChars.adopt(it.copyChars()) },
                    keyFileRawBytes = keyFileBytes?.let { SecretBytes.adopt(it.copyBytes()) },
                    secretKey128 = secretKey128?.let { SecretBytes.adopt(it.copyBytes()) }
                ).use { rawCreds ->
                    val derived = rawCreds.composeCompositeKey()
                    try {
                        val opened = VaultCredentials.fromCompositeKey(derived).use { compositeCreds ->
                            codec.read(vaultStorage.readBytes(), compositeCreds)
                        }
                        opened to derived
                    } catch (t: Throwable) {
                        derived.close()
                        throw t
                    }
                }
            }
            openedVault = vault
            derivedCompositeKey = compositeKey

            val tier = biometricBlobStore.load()?.tier
            sessionMutex.withLock {
                wipeActiveSecretsLocked()
                activeVault = vault
                activeCompositeKey = compositeKey
                activeHardwareTier = tier
                openedVault = null
                derivedCompositeKey = null
                autoLockController.setVaultUnlocked(true)
                _state.value = VaultSessionState.Unlocked(
                    vaultSnapshot = VaultUiSummary.fromVault(vault),
                    backupState = backupStateTracker.state.value,
                    hardwareTier = tier
                )
            }
            return UnlockOutcome.Success
        } catch (_: VaultAuthenticationException) {
            openedVault?.close()
            derivedCompositeKey?.close()
            return UnlockOutcome.WrongCredentials
        } catch (e: VaultCorruptionException) {
            openedVault?.close()
            derivedCompositeKey?.close()
            return UnlockOutcome.CorruptedVault(e.message ?: "Vault file is corrupted.")
        } catch (e: VaultFormatException) {
            openedVault?.close()
            derivedCompositeKey?.close()
            return UnlockOutcome.CorruptedVault(e.message ?: "Unsupported or malformed vault file.")
        } catch (t: Throwable) {
            openedVault?.close()
            derivedCompositeKey?.close()
            return UnlockOutcome.UnexpectedError(t.message ?: "Failed to unlock vault.")
        } finally {
            masterPassword?.close()
            secretKey128?.close()
            keyFileBytes?.close()
        }
    }

    /**
     * Unlocks the vault using the hardware-wrapped 32-byte composite key stored in [biometricBlobStore].
     */
    suspend fun unlockWithBiometrics(
        promptInfo: BiometricPromptSpec = BiometricPromptSpec(
            title = "Unlock Deadbolt",
            subtitle = "Authenticate to unwrap vault key"
        )
    ): UnlockOutcome {
        val wrapped = biometricBlobStore.load()
            ?: return UnlockOutcome.UnexpectedError("Biometric unlock is not configured.")

        val unwrapResult = autoLockController.withSystemDialogExemption {
            biometricManager.unwrapDekWithBiometrics(wrapped, promptInfo)
        }

        return when (unwrapResult) {
            is BiometricResult.Success -> {
                val compositeKey = unwrapResult.value
                var openedVault: Vault? = null
                try {
                    val opened = withContext(cryptoDispatcher) {
                        VaultCredentials.fromCompositeKey(compositeKey).use { creds ->
                            codec.read(vaultStorage.readBytes(), creds)
                        }
                    }
                    openedVault = opened
                    sessionMutex.withLock {
                        wipeActiveSecretsLocked()
                        activeVault = opened
                        activeCompositeKey = compositeKey
                        activeHardwareTier = wrapped.tier
                        openedVault = null
                        autoLockController.setVaultUnlocked(true)
                        _state.value = VaultSessionState.Unlocked(
                            vaultSnapshot = VaultUiSummary.fromVault(opened),
                            backupState = backupStateTracker.state.value,
                            hardwareTier = wrapped.tier
                        )
                    }
                    UnlockOutcome.Success
                } catch (_: VaultAuthenticationException) {
                    openedVault?.close()
                    compositeKey.close()
                    UnlockOutcome.WrongCredentials
                } catch (e: VaultCorruptionException) {
                    openedVault?.close()
                    compositeKey.close()
                    UnlockOutcome.CorruptedVault(e.message ?: "Vault file is corrupted.")
                } catch (e: VaultFormatException) {
                    openedVault?.close()
                    compositeKey.close()
                    UnlockOutcome.CorruptedVault(e.message ?: "Unsupported or malformed vault file.")
                } catch (t: Throwable) {
                    openedVault?.close()
                    compositeKey.close()
                    UnlockOutcome.UnexpectedError(t.message ?: "Failed to open vault with biometric key.")
                }
            }

            is BiometricResult.KeyPermanentlyInvalidated -> {
                biometricBlobStore.clear()
                biometricManager.deleteHardwareKey(wrapped.keyAlias)
                performLockAndWipe(LockReason.BIOMETRIC_INVALIDATED, biometricInvalidated = true)
                UnlockOutcome.BiometricInvalidated
            }

            is BiometricResult.Cancelled -> UnlockOutcome.Cancelled

            is BiometricResult.Lockout -> UnlockOutcome.BiometricLockout(unwrapResult.permanent)

            is BiometricResult.HardwareUnavailable -> UnlockOutcome.UnexpectedError(unwrapResult.reason)

            is BiometricResult.Error -> UnlockOutcome.UnexpectedError(unwrapResult.message)
        }
    }

    /**
     * Immediately locks the vault, closes/wipes the in-memory [Vault] and active composite key,
     * clears the OS clipboard, and transitions to [VaultSessionState.Locked].
     */
    suspend fun lockNow(reason: LockReason = LockReason.USER_MANUAL) {
        autoLockController.setVaultUnlocked(false)
        performLockAndWipe(reason, biometricInvalidated = (reason == LockReason.BIOMETRIC_INVALIDATED))
    }

    /**
     * Scoped secret accessor for Step 5B's Entry Detail / Reveal UI so raw [SecretChars] never
     * enters Compose `StateFlow` objects.
     */
    suspend fun <R> withEntryPassword(
        entryUuid: VaultUuid,
        block: (SecretChars) -> R
    ): R? = sessionMutex.withLock {
        val vault = activeVault ?: return@withLock null
        val entry = vault.rootGroup.findEntry(entryUuid) ?: return@withLock null
        block(entry.password)
    }

    suspend fun copyEntryPassword(entryUuid: VaultUuid): Boolean = sessionMutex.withLock {
        val vault = activeVault ?: return@withLock false
        val entry = vault.rootGroup.findEntry(entryUuid) ?: return@withLock false
        secureClipboard.copySecret(label = "${entry.title.ifBlank { "Entry" }} password", secret = entry.password)
        autoLockController.onUserInteraction()
        true
    }

    suspend fun copyEntryUsername(entryUuid: VaultUuid): Boolean = sessionMutex.withLock {
        val vault = activeVault ?: return@withLock false
        val entry = vault.rootGroup.findEntry(entryUuid) ?: return@withLock false
        secureClipboard.copyPlainText(label = "${entry.title.ifBlank { "Entry" }} username", text = entry.username)
        autoLockController.onUserInteraction()
        true
    }

    /**
     * Applies a pure mutation to the live vault, commits atomically via [AtomicFileStorage.writeAtomically],
     * increments [BackupStateTracker], wipes the superseded [Vault] instance, and refreshes UI state.
     */
    suspend fun mutateAndSave(mutator: (Vault) -> Vault): Result<Unit> = sessionMutex.withLock {
        val currentVault = activeVault
            ?: return@withLock Result.failure(IllegalStateException("Vault is locked."))
        val compositeKey = activeCompositeKey
            ?: return@withLock Result.failure(IllegalStateException("No active composite key."))

        var updatedVault: Vault? = null
        try {
            val mutated = mutator(currentVault)
            updatedVault = mutated
            withContext(cryptoDispatcher) {
                VaultCredentials.fromCompositeKey(compositeKey).use { creds ->
                    val kdbxBytes = codec.write(mutated, creds, writeOptions)
                    vaultStorage.writeAtomically(kdbxBytes) { written ->
                        codec.verifyContainerIntegrity(written, creds)
                    }
                }
            }
            currentVault.close()
            activeVault = mutated
            updatedVault = null
            backupStateTracker.recordVaultMutation()
            _state.value = VaultSessionState.Unlocked(
                vaultSnapshot = VaultUiSummary.fromVault(mutated),
                backupState = backupStateTracker.state.value,
                hardwareTier = activeHardwareTier
            )
            Result.success(Unit)
        } catch (t: Throwable) {
            updatedVault?.close()
            Result.failure(t)
        }
    }

    /**
     * Exports the verified encrypted local `.kdbx` bytes via SAF/DocumentPicker inside a
     * background-lock exemption, resetting [BackupStateTracker] on success.
     */
    suspend fun exportBackupViaSaf(): DocumentExportResult {
        if (!vaultStorage.exists()) {
            return DocumentExportResult.Error("No local vault file found to export.")
        }
        val payload = try {
            vaultStorage.readBytes()
        } catch (t: Throwable) {
            return DocumentExportResult.Error(t.message ?: "Failed to read local vault file.")
        }
        val now = clockEpochSeconds()
        val suggestedName = BackupFileNaming.formatBackupFileName(now)

        val result = autoLockController.withSystemDialogExemption {
            documentBridge.exportEncryptedVault(suggestedName, payload)
        }
        if (result is DocumentExportResult.Success) {
            backupStateTracker.recordExportSuccess(now, result.displayName)
        }
        return result
    }

    suspend fun pickKeyFileViaSaf(): KeyFileImportResult =
        autoLockController.withSystemDialogExemption {
            documentBridge.importKeyFile()
        }

    /** Audit/test helper confirming zero decrypted secrets remain in RAM when locked. */
    internal fun hasLiveSecretsInMemory(): Boolean =
        activeVault != null || activeCompositeKey != null

    private suspend fun performLockAndWipe(reason: LockReason, biometricInvalidated: Boolean) {
        sessionMutex.withLock {
            wipeActiveSecretsLocked()
            secureClipboard.clearNow()
            if (vaultStorage.exists()) {
                _state.value = buildLockedState(
                    lastLockReason = reason,
                    biometricInvalidatedNotice = biometricInvalidated
                )
            } else {
                _state.value = VaultSessionState.NeedsOnboarding
            }
        }
    }

    private fun wipeActiveSecretsLocked() {
        activeVault?.close()
        activeVault = null
        activeCompositeKey?.close()
        activeCompositeKey = null
        activeHardwareTier = null
    }

    private fun buildLockedState(
        lastLockReason: LockReason?,
        biometricInvalidatedNotice: Boolean
    ): VaultSessionState.Locked = VaultSessionState.Locked(
        hasBiometricBlob = biometricBlobStore.load() != null,
        biometricAvailability = biometricManager.checkAvailability(),
        lastLockReason = lastLockReason,
        biometricInvalidatedNotice = biometricInvalidatedNotice
    )

    private fun formatIsoDateFromFileName(fileName: String): String {
        // `deadbolt-emergency-kit-YYYY-MM-DD.pdf` -> `YYYY-MM-DD`
        val stem = fileName.removeSuffix(".pdf")
        return if (stem.length >= 10) stem.takeLast(10) else "UTC"
    }
}
