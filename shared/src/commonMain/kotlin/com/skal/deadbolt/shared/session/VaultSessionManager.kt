package com.skal.deadbolt.shared.session

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.generator.GeneratedSecret
import com.skal.deadbolt.core.generator.strength.PasswordStrengthEvaluator
import com.skal.deadbolt.core.platform.biometrics.BiometricBlobStore
import com.skal.deadbolt.core.platform.biometrics.BiometricPromptSpec
import com.skal.deadbolt.core.platform.biometrics.BiometricResult
import com.skal.deadbolt.core.platform.biometrics.HardwareBiometricManager
import com.skal.deadbolt.core.platform.biometrics.HardwareSecurityTier
import com.skal.deadbolt.core.platform.clipboard.SecureClipboard
import com.skal.deadbolt.core.platform.emergency.EmergencyKitData
import com.skal.deadbolt.core.platform.emergency.EmergencyKitPdfExporter
import com.skal.deadbolt.core.platform.security.AutoLockConfig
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
import com.skal.deadbolt.core.vault.merge.ConflictResolution
import com.skal.deadbolt.core.vault.merge.VaultDiff
import com.skal.deadbolt.core.vault.merge.VaultMerger
import com.skal.deadbolt.core.vault.model.FieldValue
import com.skal.deadbolt.core.vault.model.GeneratorHistoryRecord
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultEntry
import com.skal.deadbolt.core.vault.model.VaultTimes
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.ops.VaultMutator
import com.skal.deadbolt.core.vault.storage.AtomicFileStorage
import com.skal.deadbolt.shared.currentEpochSeconds
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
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
 * - Decrypted [Vault], derived 32-byte composite key [SecretBytes], and pending remote merge vaults
 *   are held privately behind [sessionMutex] and NEVER exposed inside [StateFlow] UI state.
 * - Any [AutoLockController] lock event or manual [lockNow] immediately calls `Vault.close()`,
 *   `SecretBytes.close()`, wipes pending import bytes, and calls `SecureClipboard.clearNow()`.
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
    private val autoLockConfigStore: AutoLockConfigStore? = null,
    private val cryptoDispatcher: CoroutineDispatcher = Dispatchers.Default,
    val writeOptions: KdbxWriteOptions = KdbxWriteOptions(),
    private val clockEpochSeconds: () -> Long = ::currentEpochSeconds
) {
    private val sessionMutex = Mutex()

    private var activeVault: Vault? = null
    private var activeCompositeKey: SecretBytes? = null
    private var activeHardwareTier: HardwareSecurityTier? = null
    private var lastKnownVaultName: String? = null
    private var vaultRevisionCounter: Long = 0L

    private var pendingImportFileName: String? = null
    private var pendingImportRawBytes: ByteArray? = null
    private var pendingRemoteVault: Vault? = null
    private var pendingDiff: VaultDiff? = null
    private var pendingImportUiState: PendingImportUiState? = null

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

    suspend fun createVault(
        vaultName: String,
        masterPassword: SecretChars,
        secretKey128: SecretBytes? = null,
        keyFileBytes: SecretBytes? = null,
        enableBiometrics: Boolean = false
    ): Result<Unit> {
        val startEpoch = autoLockController.securityEpoch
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

            runCatching {
                withContext(NonCancellable + cryptoDispatcher) {
                    backupStateTracker.reset()
                    backupStateTracker.recordVaultMutation()
                }
            }

            sessionMutex.withLock {
                if (isUnlockAbortedByLifecycle(startEpoch)) {
                    wipeActiveSecretsLocked()
                    vault.close()
                    compositeKey.close()
                    createdVault = null
                    derivedCompositeKey = null
                    autoLockController.setVaultUnlocked(false)
                    _state.value = buildLockedState(
                        lastLockReason = autoLockController.lastEpochReason ?: LockReason.BACKGROUNDED,
                        biometricInvalidatedNotice = false
                    )
                    return Result.success(Unit)
                }
                wipeActiveSecretsLocked()
                activeVault = vault
                activeCompositeKey = compositeKey
                activeHardwareTier = tier
                createdVault = null
                derivedCompositeKey = null
                vaultRevisionCounter++
                autoLockController.setVaultUnlocked(true)
                publishUnlockedLocked(vault)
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
                        lastKnownVaultName = null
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

    suspend fun unlockWithCredentials(
        masterPassword: SecretChars?,
        secretKey128: SecretBytes? = null,
        keyFileBytes: SecretBytes? = null
    ): UnlockOutcome {
        val startEpoch = autoLockController.securityEpoch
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

            val tier = withContext(cryptoDispatcher) { biometricBlobStore.load()?.tier }
            sessionMutex.withLock {
                if (isUnlockAbortedByLifecycle(startEpoch)) {
                    vault.close()
                    compositeKey.close()
                    openedVault = null
                    derivedCompositeKey = null
                    return UnlockOutcome.Cancelled
                }
                wipeActiveSecretsLocked()
                activeVault = vault
                activeCompositeKey = compositeKey
                activeHardwareTier = tier
                openedVault = null
                derivedCompositeKey = null
                vaultRevisionCounter++
                autoLockController.setVaultUnlocked(true)
                publishUnlockedLocked(vault)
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

    suspend fun unlockWithBiometrics(
        promptInfo: BiometricPromptSpec = BiometricPromptSpec(
            title = "Unlock Deadbolt",
            subtitle = "Authenticate to unwrap vault key"
        )
    ): UnlockOutcome {
        val wrapped = withContext(cryptoDispatcher) { biometricBlobStore.load() }
            ?: return UnlockOutcome.UnexpectedError("Biometric unlock is not configured.")

        val startEpoch = autoLockController.securityEpoch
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
                        if (isUnlockAbortedByLifecycle(startEpoch)) {
                            opened.close()
                            compositeKey.close()
                            openedVault = null
                            return UnlockOutcome.Cancelled
                        }
                        wipeActiveSecretsLocked()
                        activeVault = opened
                        activeCompositeKey = compositeKey
                        activeHardwareTier = wrapped.tier
                        openedVault = null
                        vaultRevisionCounter++
                        autoLockController.setVaultUnlocked(true)
                        publishUnlockedLocked(opened)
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
                withContext(cryptoDispatcher) { biometricBlobStore.clear() }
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

    suspend fun lockNow(reason: LockReason = LockReason.USER_MANUAL) {
        autoLockController.setVaultUnlocked(false)
        performLockAndWipe(reason, biometricInvalidated = (reason == LockReason.BIOMETRIC_INVALIDATED))
    }

    // -------------------------------------------------------------------------
    // Vault Query, Scoped Secret Reads & One-Tap Copy
    // -------------------------------------------------------------------------

    fun searchActiveEntries(
        query: String,
        filter: VaultFilterChip = VaultFilterChip.ALL
    ): List<EntryListItem> {
        val unlocked = _state.value as? VaultSessionState.Unlocked ?: return emptyList()
        return unlocked.vaultSnapshot.filterEntries(query, filter)
    }

    suspend fun readEntryDetail(entryUuid: VaultUuid): EntryDetailMetadata? = sessionMutex.withLock {
        val vault = activeVault ?: return@withLock null
        val pair = vault.rootGroup.allEntriesWithParent().firstOrNull { (_, e) -> e.uuid == entryUuid }
            ?: return@withLock null
        val (parentUuid, entry) = pair
        val inBin = vault.meta.recycleBinUuid != null && parentUuid == vault.meta.recycleBinUuid

        val customFieldsMeta = entry.customFields.map { (name, fieldValue) ->
            when (fieldValue) {
                is FieldValue.Plain -> CustomFieldMetadata(
                    name = name,
                    isProtected = false,
                    plainValue = fieldValue.value
                )
                is FieldValue.Protected -> CustomFieldMetadata(
                    name = name,
                    isProtected = true,
                    plainValue = null
                )
            }
        }

        val historyMeta = entry.history.mapIndexed { idx, snap ->
            EntryHistoryItemMetadata(
                index = idx,
                modifiedEpochSeconds = snap.times.lastModificationTime,
                title = snap.title,
                username = snap.username,
                hasPassword = snap.password.size > 0
            )
        }

        EntryDetailMetadata(
            uuid = entry.uuid,
            title = entry.title,
            username = entry.username,
            url = entry.url,
            notes = entry.notes,
            category = entry.category,
            tags = entry.tags.toList(),
            inRecycleBin = inBin,
            hasPassword = entry.password.size > 0,
            hasOtp = entry.otpUri != null && entry.otpUri!!.size > 0,
            createdEpochSeconds = entry.times.creationTime,
            lastModifiedEpochSeconds = entry.times.lastModificationTime,
            customFields = customFieldsMeta,
            history = historyMeta
        )
    }

    suspend fun readEntrySecrets(entryUuid: VaultUuid): EntrySecretBundle? = sessionMutex.withLock {
        val vault = activeVault ?: return@withLock null
        val entry = vault.rootGroup.findEntry(entryUuid) ?: return@withLock null

        val passwordCopy = SecretChars.adopt(entry.password.copyChars())
        var otpCopy: SecretChars? = null
        val protectedCopies = linkedMapOf<String, SecretChars>()
        val historyCopies = linkedMapOf<Int, SecretChars>()

        try {
            val strength = PasswordStrengthEvaluator.evaluate(passwordCopy)
            otpCopy = entry.otpUri?.let { SecretChars.adopt(it.copyChars()) }
            for ((name, value) in entry.customFields) {
                if (value is FieldValue.Protected) {
                    protectedCopies[name] = SecretChars.adopt(value.value.copyChars())
                }
            }
            entry.history.forEachIndexed { idx, snap ->
                historyCopies[idx] = SecretChars.adopt(snap.password.copyChars())
            }
            autoLockController.onUserInteraction()
            EntrySecretBundle(
                entryUuid = entry.uuid,
                password = passwordCopy,
                passwordStrength = strength,
                otpUri = otpCopy,
                protectedCustomFields = protectedCopies,
                historyPasswords = historyCopies
            )
        } catch (t: Throwable) {
            passwordCopy.close()
            otpCopy?.close()
            protectedCopies.values.forEach { it.close() }
            historyCopies.values.forEach { it.close() }
            throw t
        }
    }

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
        if (entry.password.size == 0) return@withLock false
        secureClipboard.copySecret(
            label = "${entry.title.ifBlank { "Entry" }} password",
            secret = entry.password
        )
        autoLockController.onUserInteraction()
        true
    }

    suspend fun copyEntryUsername(entryUuid: VaultUuid): Boolean = sessionMutex.withLock {
        val vault = activeVault ?: return@withLock false
        val entry = vault.rootGroup.findEntry(entryUuid) ?: return@withLock false
        if (entry.username.isBlank()) return@withLock false
        secureClipboard.copyPlainText(
            label = "${entry.title.ifBlank { "Entry" }} username",
            text = entry.username
        )
        autoLockController.onUserInteraction()
        true
    }

    suspend fun copyEntryOtp(entryUuid: VaultUuid): Boolean = sessionMutex.withLock {
        val vault = activeVault ?: return@withLock false
        val entry = vault.rootGroup.findEntry(entryUuid) ?: return@withLock false
        val otp = entry.otpUri ?: return@withLock false
        if (otp.size == 0) return@withLock false
        secureClipboard.copySecret(
            label = "${entry.title.ifBlank { "Entry" }} TOTP",
            secret = otp
        )
        autoLockController.onUserInteraction()
        true
    }

    suspend fun copyProtectedCustomField(entryUuid: VaultUuid, fieldName: String): Boolean =
        sessionMutex.withLock {
            val vault = activeVault ?: return@withLock false
            val entry = vault.rootGroup.findEntry(entryUuid) ?: return@withLock false
            val field = entry.customFields[fieldName] ?: return@withLock false
            when (field) {
                is FieldValue.Protected -> {
                    if (field.value.size == 0) return@withLock false
                    secureClipboard.copySecret(label = fieldName, secret = field.value)
                }
                is FieldValue.Plain -> {
                    if (field.value.isBlank()) return@withLock false
                    secureClipboard.copyPlainText(label = fieldName, text = field.value)
                }
            }
            autoLockController.onUserInteraction()
            true
        }

    suspend fun copyHistoryPassword(entryUuid: VaultUuid, historyIndex: Int): Boolean =
        sessionMutex.withLock {
            val vault = activeVault ?: return@withLock false
            val entry = vault.rootGroup.findEntry(entryUuid) ?: return@withLock false
            val snap = entry.history.getOrNull(historyIndex) ?: return@withLock false
            if (snap.password.size == 0) return@withLock false
            secureClipboard.copySecret(
                label = "${entry.title.ifBlank { "Entry" }} previous password",
                secret = snap.password
            )
            autoLockController.onUserInteraction()
            true
        }

    // -------------------------------------------------------------------------
    // Entry CRUD, History Restore & Recycle Bin
    // -------------------------------------------------------------------------

    suspend fun createEntry(draft: EntryDraft): Result<VaultUuid> {
        try {
            val cleanTitle = draft.title.trim()
            if (cleanTitle.isEmpty()) {
                return Result.failure(IllegalArgumentException("Entry title cannot be empty."))
            }
            val now = clockEpochSeconds()
            val newUuid = VaultUuid.random()
            val newEntry = buildVaultEntryFromDraft(newUuid, draft, now)
            return try {
                val res = mutateAndSave { vault ->
                    VaultMutator.addEntry(vault, newEntry, nowEpochSeconds = now)
                }
                autoLockController.onUserInteraction()
                res.map { newUuid }
            } finally {
                newEntry.close()
            }
        } finally {
            draft.close()
        }
    }

    suspend fun updateEntry(uuid: VaultUuid, draft: EntryDraft): Result<Unit> {
        try {
            val cleanTitle = draft.title.trim()
            if (cleanTitle.isEmpty()) {
                return Result.failure(IllegalArgumentException("Entry title cannot be empty."))
            }
            val now = clockEpochSeconds()
            val cleanTags = draft.tags.map { it.trim() }.filter { it.isNotEmpty() }.distinct()

            val res = mutateAndSave { vault ->
                VaultMutator.updateEntry(vault, uuid, nowEpochSeconds = now) { existingCopy ->
                    existingCopy.use { base ->
                        val customFieldMap = buildCustomFieldMap(draft.customFields)
                        val otpCopy = draft.otpUri?.takeIf { !it.isDestroyed && it.size > 0 }
                            ?.let { SecretChars.adopt(it.copyChars()) }
                        base.deepCopy(
                            title = cleanTitle,
                            username = draft.username.trim(),
                            password = SecretChars.adopt(draft.password.copyChars()),
                            url = draft.url.trim(),
                            notes = draft.notes,
                            otpUri = otpCopy,
                            category = draft.category,
                            tags = cleanTags,
                            customFields = customFieldMap
                        )
                    }
                }
            }
            autoLockController.onUserInteraction()
            return res
        } finally {
            draft.close()
        }
    }

    suspend fun restoreHistoryVersion(uuid: VaultUuid, historyIndex: Int): Result<Unit> {
        val now = clockEpochSeconds()
        val res = mutateAndSave { vault ->
            val current = vault.rootGroup.findEntry(uuid)
                ?: throw IllegalArgumentException("Entry $uuid not found in vault.")
            require(historyIndex in current.history.indices) {
                "History index $historyIndex out of bounds."
            }
            VaultMutator.updateEntry(vault, uuid, nowEpochSeconds = now) { existingCopy ->
                existingCopy.use { base ->
                    val targetSnap = base.history[historyIndex]
                    base.deepCopy(
                        iconId = targetSnap.iconId,
                        tags = targetSnap.tags.toList(),
                        title = targetSnap.title,
                        username = targetSnap.username,
                        password = SecretChars.adopt(targetSnap.password.copyChars()),
                        url = targetSnap.url,
                        notes = targetSnap.notes,
                        otpUri = targetSnap.otpUri?.let { SecretChars.adopt(it.copyChars()) },
                        category = targetSnap.category,
                        androidBindings = targetSnap.androidBindings.toList(),
                        customFields = targetSnap.customFields.mapValues { (_, v) -> v.deepCopyValue() },
                        attachmentRefs = targetSnap.attachmentRefs.toMap(),
                        customData = targetSnap.customData.toMap(),
                        preservedXmlChildren = targetSnap.preservedXmlChildren.toList()
                    )
                }
            }
        }
        autoLockController.onUserInteraction()
        return res
    }

    suspend fun moveEntryToRecycleBin(uuid: VaultUuid): Result<Unit> {
        val now = clockEpochSeconds()
        val res = mutateAndSave { vault ->
            VaultMutator.moveToRecycleBin(vault, uuid, nowEpochSeconds = now)
        }
        autoLockController.onUserInteraction()
        return res
    }

    suspend fun restoreEntryFromRecycleBin(uuid: VaultUuid): Result<Unit> {
        val now = clockEpochSeconds()
        val res = mutateAndSave { vault ->
            VaultMutator.restoreFromRecycleBin(vault, uuid, nowEpochSeconds = now)
        }
        autoLockController.onUserInteraction()
        return res
    }

    suspend fun permanentlyDeleteEntry(uuid: VaultUuid): Result<Unit> {
        val now = clockEpochSeconds()
        val res = mutateAndSave { vault ->
            VaultMutator.permanentlyDelete(vault, uuid, nowEpochSeconds = now)
        }
        autoLockController.onUserInteraction()
        return res
    }

    suspend fun emptyRecycleBin(): Result<Int> = sessionMutex.withLock {
        val currentVault = activeVault
            ?: return@withLock Result.failure(IllegalStateException("Vault is locked."))
        val binUuid = currentVault.meta.recycleBinUuid
        val binEntryUuids = if (binUuid == null) {
            emptyList()
        } else {
            currentVault.rootGroup.allEntriesWithParent()
                .filter { (parentUuid, _) -> parentUuid == binUuid }
                .map { (_, entry) -> entry.uuid }
        }
        if (binEntryUuids.isEmpty()) {
            autoLockController.onUserInteraction()
            return@withLock Result.success(0)
        }
        val now = clockEpochSeconds()
        val res = mutateAndSaveLocked { vault ->
            var current = vault.deepCopy()
            try {
                for (id in binEntryUuids) {
                    val next = VaultMutator.permanentlyDelete(current, id, nowEpochSeconds = now)
                    current.close()
                    current = next
                }
                current
            } catch (t: Throwable) {
                current.close()
                throw t
            }
        }
        autoLockController.onUserInteraction()
        res.map { binEntryUuids.size }
    }

    // -------------------------------------------------------------------------
    // Encrypted Generator History Integration
    // -------------------------------------------------------------------------

    suspend fun recordGeneratedSecret(generated: GeneratedSecret): Result<Unit> {
        if (generated.secret.isDestroyed || generated.secret.size == 0) {
            return Result.failure(IllegalArgumentException("Generated secret is empty or already wiped."))
        }
        val now = clockEpochSeconds()
        val createdAt = if (generated.createdAtEpochSeconds > 0L) generated.createdAtEpochSeconds else now
        val record = GeneratorHistoryRecord(
            id = VaultUuid.random(),
            createdAtEpochSeconds = createdAt,
            secret = SecretChars.adopt(generated.secret.copyChars()),
            mode = generated.mode.name,
            entropyBits = generated.entropyBits
        )
        return try {
            val res = mutateAndSave { vault ->
                VaultMutator.appendGeneratorHistory(vault, record, nowEpochSeconds = now)
            }
            autoLockController.onUserInteraction()
            res
        } finally {
            record.close()
        }
    }

    fun listGeneratorHistory(): List<GeneratorHistoryItemSummary> {
        val unlocked = _state.value as? VaultSessionState.Unlocked ?: return emptyList()
        return unlocked.generatorHistory
    }

    suspend fun copyGeneratorHistoryItem(id: VaultUuid): Boolean = sessionMutex.withLock {
        val vault = activeVault ?: return@withLock false
        val record = vault.generatorHistory.firstOrNull { it.id == id } ?: return@withLock false
        secureClipboard.copySecret(label = "Generated secret", secret = record.secret)
        autoLockController.onUserInteraction()
        true
    }

    suspend fun readGeneratorHistorySecret(id: VaultUuid): SecretChars? = sessionMutex.withLock {
        val vault = activeVault ?: return@withLock null
        val record = vault.generatorHistory.firstOrNull { it.id == id } ?: return@withLock null
        autoLockController.onUserInteraction()
        SecretChars.adopt(record.secret.copyChars())
    }

    suspend fun clearGeneratorHistory(): Result<Unit> = sessionMutex.withLock {
        val currentVault = activeVault
            ?: return@withLock Result.failure(IllegalStateException("Vault is locked."))
        if (currentVault.generatorHistory.isEmpty()) {
            autoLockController.onUserInteraction()
            return@withLock Result.success(Unit)
        }
        val res = mutateAndSaveLocked { vault ->
            vault.ensureOpen()
            Vault(
                meta = vault.meta,
                rootGroup = vault.rootGroup.deepCopy(),
                deletedObjects = vault.deletedObjects.toList(),
                attachments = vault.attachments.mapValues { (_, v) -> v.deepCopy() },
                generatorHistory = emptyList(),
                publicCustomData = vault.publicCustomData
            )
        }
        autoLockController.onUserInteraction()
        res
    }

    // -------------------------------------------------------------------------
    // SAF Export + Import, Visual Diff & Entry-Level Merge
    // -------------------------------------------------------------------------

    suspend fun exportBackupViaSaf(): DocumentExportResult {
        val payload = try {
            withContext(cryptoDispatcher) {
                if (!vaultStorage.exists()) null else vaultStorage.readBytes()
            }
        } catch (t: Throwable) {
            return DocumentExportResult.Error(t.message ?: "Failed to read local vault file.")
        } ?: return DocumentExportResult.Error("No local vault file found to export.")
        val now = clockEpochSeconds()
        val suggestedName = BackupFileNaming.formatBackupFileName(now)

        val result = autoLockController.withSystemDialogExemption {
            documentBridge.exportEncryptedVault(suggestedName, payload)
        }
        if (result is DocumentExportResult.Success) {
            withContext(cryptoDispatcher) {
                backupStateTracker.recordExportSuccess(now, result.displayName)
            }
        }
        return result
    }

    suspend fun pickBackupForImportViaSaf(): Result<String> {
        val importRes = autoLockController.withSystemDialogExemption {
            documentBridge.importEncryptedVault()
        }
        return when (importRes) {
            is DocumentImportResult.Success -> {
                val bytes = importRes.bytes
                try {
                    withContext(cryptoDispatcher) {
                        codec.inspectHeader(bytes)
                    }
                    sessionMutex.withLock {
                        val vault = activeVault
                        if (vault == null) {
                            bytes.fill(0)
                            return Result.failure(IllegalStateException("Vault is locked."))
                        }
                        wipePendingImportLocked()
                        pendingImportFileName = importRes.displayName
                        pendingImportRawBytes = bytes
                        pendingImportUiState = PendingImportUiState.AwaitingCredentials(
                            displayName = importRes.displayName,
                            sizeBytes = bytes.size
                        )
                        publishUnlockedLocked(vault)
                    }
                    autoLockController.onUserInteraction()
                    Result.success(importRes.displayName)
                } catch (t: Throwable) {
                    bytes.fill(0)
                    Result.failure(
                        IllegalArgumentException(t.message ?: "Selected file is not a valid KDBX 4 vault.")
                    )
                }
            }

            is DocumentImportResult.Cancelled ->
                Result.failure(IllegalStateException("Import cancelled."))

            is DocumentImportResult.FileTooLarge ->
                Result.failure(IllegalArgumentException("Backup exceeds ${importRes.maxBytes / (1024 * 1024)} MiB limit."))

            is DocumentImportResult.Error ->
                Result.failure(IllegalStateException(importRes.message))
        }
    }

    suspend fun previewBackupImport(
        remoteBytes: ByteArray,
        credentials: VaultCredentials,
        displayName: String = "backup.kdbx"
    ): ImportPreviewResult {
        var decryptedRemote: Vault? = null
        return try {
            val remoteVault = withContext(cryptoDispatcher) {
                codec.read(remoteBytes, credentials)
            }
            decryptedRemote = remoteVault

            sessionMutex.withLock {
                val localVault = activeVault
                if (localVault == null) {
                    remoteVault.close()
                    decryptedRemote = null
                    return@withLock ImportPreviewResult.VaultLocked
                }

                val diff = withContext(cryptoDispatcher) {
                    VaultMerger.diff(local = localVault, remote = remoteVault)
                }
                val summary = buildVaultDiffSummary(localVault, remoteVault, diff)

                pendingRemoteVault?.close()
                pendingRemoteVault = remoteVault
                decryptedRemote = null
                pendingDiff = diff
                pendingImportFileName = pendingImportFileName ?: displayName
                if (pendingImportRawBytes == null) {
                    pendingImportRawBytes = remoteBytes.copyOf()
                }
                pendingImportUiState = PendingImportUiState.ReadyToMerge(
                    displayName = pendingImportFileName ?: displayName,
                    diffSummary = summary
                )
                publishUnlockedLocked(localVault)
                autoLockController.onUserInteraction()
                ImportPreviewResult.Ready(summary)
            }
        } catch (_: VaultAuthenticationException) {
            decryptedRemote?.close()
            ImportPreviewResult.WrongCredentials
        } catch (e: VaultCorruptionException) {
            decryptedRemote?.close()
            ImportPreviewResult.CorruptedVault(e.message ?: "Backup file is corrupted.")
        } catch (e: VaultFormatException) {
            decryptedRemote?.close()
            ImportPreviewResult.CorruptedVault(e.message ?: "Unsupported or malformed backup file.")
        } catch (t: Throwable) {
            decryptedRemote?.close()
            ImportPreviewResult.UnexpectedError(t.message ?: "Failed to decrypt backup file.")
        } finally {
            credentials.close()
        }
    }

    suspend fun previewPendingBackupCredentials(
        masterPassword: SecretChars?,
        secretKey128: SecretBytes? = null,
        keyFileBytes: SecretBytes? = null
    ): ImportPreviewResult {
        var bytesCopy: ByteArray? = null
        var fileName = "backup.kdbx"
        try {
            if (masterPassword == null && secretKey128 == null && keyFileBytes == null) {
                return ImportPreviewResult.WrongCredentials
            }
            val loaded = sessionMutex.withLock {
                val raw = pendingImportRawBytes ?: return@withLock null
                fileName = pendingImportFileName ?: "backup.kdbx"
                raw.copyOf()
            } ?: return ImportPreviewResult.UnexpectedError("No backup file selected.")
            bytesCopy = loaded

            val creds = VaultCredentials(
                masterPassword = masterPassword?.let { SecretChars.adopt(it.copyChars()) },
                keyFileRawBytes = keyFileBytes?.let { SecretBytes.adopt(it.copyBytes()) },
                secretKey128 = secretKey128?.let { SecretBytes.adopt(it.copyBytes()) }
            )
            return previewBackupImport(
                remoteBytes = loaded,
                credentials = creds,
                displayName = fileName
            )
        } finally {
            bytesCopy?.fill(0)
            masterPassword?.close()
            secretKey128?.close()
            keyFileBytes?.close()
        }
    }

    suspend fun applyPendingMerge(
        resolutions: Map<VaultUuid, ConflictResolution> = emptyMap()
    ): Result<MergeSummary> = sessionMutex.withLock {
        val currentVault = activeVault
            ?: return@withLock Result.failure(IllegalStateException("Vault is locked."))
        val compositeKey = activeCompositeKey
            ?: return@withLock Result.failure(IllegalStateException("No active composite key."))
        val remoteVault = pendingRemoteVault
            ?: return@withLock Result.failure(IllegalStateException("No pending backup import to merge."))

        var mergedVault: Vault? = null
        try {
            val now = clockEpochSeconds()
            val mergeResult = withContext(cryptoDispatcher) {
                VaultMerger.applyMerge(
                    local = currentVault,
                    remote = remoteVault,
                    resolutions = resolutions,
                    nowEpochSeconds = now
                )
            }
            mergedVault = mergeResult.mergedVault

            withContext(cryptoDispatcher) {
                VaultCredentials.fromCompositeKey(compositeKey).use { creds ->
                    val kdbxBytes = codec.write(mergeResult.mergedVault, creds, writeOptions)
                    vaultStorage.writeAtomically(kdbxBytes) { written ->
                        codec.verifyContainerIntegrity(written, creds)
                    }
                }
            }

            currentVault.close()
            activeVault = mergeResult.mergedVault
            mergedVault = null
            vaultRevisionCounter++
            wipePendingImportLocked()
            runCatching {
                withContext(NonCancellable + cryptoDispatcher) {
                    backupStateTracker.recordVaultMutation()
                }
            }
            publishUnlockedLocked(mergeResult.mergedVault)

            val summary = MergeSummary(
                addedCount = mergeResult.addedCount,
                updatedCount = mergeResult.fastForwardedCount,
                deletedCount = mergeResult.deletedCount,
                resurrectedCount = mergeResult.resurrectedCount,
                resolvedConflictsCount = mergeResult.resolvedConflictsCount,
                createdDuplicatesCount = mergeResult.createdDuplicates.size
            )
            autoLockController.onUserInteraction()
            Result.success(summary)
        } catch (t: Throwable) {
            mergedVault?.close()
            Result.failure(t)
        }
    }

    suspend fun cancelPendingImport() {
        sessionMutex.withLock {
            wipePendingImportLocked()
            activeVault?.let { publishUnlockedLocked(it) }
        }
    }

    // -------------------------------------------------------------------------
    // Security Settings: Master Credentials, Biometrics, Auto-Lock & Emergency Kit
    // -------------------------------------------------------------------------

    suspend fun changeMasterCredentials(
        currentPassword: SecretChars?,
        currentSecretKey: SecretBytes? = null,
        currentKeyFile: SecretBytes? = null,
        newPassword: SecretChars,
        newSecretKey: SecretBytes? = null,
        newKeyFile: SecretBytes? = null,
        rewrapBiometrics: Boolean
    ): Result<ChangeCredentialsResult> {
        var newCompositeKey: SecretBytes? = null
        try {
            if (newPassword.size == 0 && newSecretKey == null && newKeyFile == null) {
                return Result.failure(IllegalArgumentException("New Master Password cannot be empty."))
            }
            if (currentPassword == null && currentSecretKey == null && currentKeyFile == null) {
                return Result.failure(IllegalArgumentException("Current credentials are required."))
            }

            val rotationResult = sessionMutex.withLock {
                val vault = activeVault
                    ?: return@withLock Result.failure<Unit>(IllegalStateException("Vault is locked."))

                val verifiedCurrent = withContext(cryptoDispatcher) {
                    try {
                        VaultCredentials(
                            masterPassword = currentPassword?.let { SecretChars.adopt(it.copyChars()) },
                            keyFileRawBytes = currentKeyFile?.let { SecretBytes.adopt(it.copyBytes()) },
                            secretKey128 = currentSecretKey?.let { SecretBytes.adopt(it.copyBytes()) }
                        ).use { currentCreds ->
                            codec.verifyContainerIntegrity(vaultStorage.readBytes(), currentCreds)
                        }
                        true
                    } catch (_: VaultAuthenticationException) {
                        false
                    }
                }
                if (!verifiedCurrent) {
                    return@withLock Result.failure<Unit>(
                        IllegalArgumentException("Current Master Password, Secret Key, or Key File is incorrect.")
                    )
                }

                val derivedNewKey = withContext(cryptoDispatcher) {
                    VaultCredentials(
                        masterPassword = SecretChars.adopt(newPassword.copyChars()),
                        keyFileRawBytes = newKeyFile?.let { SecretBytes.adopt(it.copyBytes()) },
                        secretKey128 = newSecretKey?.let { SecretBytes.adopt(it.copyBytes()) }
                    ).use { newCreds ->
                        newCreds.composeCompositeKey()
                    }
                }
                newCompositeKey = derivedNewKey

                val snapshotForWrite = vault.deepCopy()
                try {
                    withContext(cryptoDispatcher) {
                        VaultCredentials.fromCompositeKey(derivedNewKey).use { creds ->
                            val kdbxBytes = codec.write(snapshotForWrite, creds, writeOptions)
                            vaultStorage.writeAtomically(kdbxBytes) { written ->
                                codec.verifyContainerIntegrity(written, creds)
                            }
                        }
                    }
                } finally {
                    snapshotForWrite.close()
                }

                activeCompositeKey?.close()
                activeCompositeKey = derivedNewKey
                newCompositeKey = null

                val oldAlias = withContext(NonCancellable + cryptoDispatcher) {
                    val alias = runCatching { biometricBlobStore.load()?.keyAlias }.getOrNull()
                        ?: BiometricPromptSpec.DEFAULT_KEY_ALIAS
                    runCatching { biometricBlobStore.clear() }
                    runCatching { backupStateTracker.recordVaultMutation() }
                    alias
                }
                runCatching { biometricManager.deleteHardwareKey(oldAlias) }
                activeHardwareTier = null

                vaultRevisionCounter++
                publishUnlockedLocked(vault)
                Result.success(Unit)
            }

            if (rotationResult.isFailure) {
                return Result.failure(
                    rotationResult.exceptionOrNull() ?: IllegalStateException("Failed to rotate credentials.")
                )
            }

            if (!rewrapBiometrics) {
                autoLockController.onUserInteraction()
                return Result.success(ChangeCredentialsResult(biometricsRewrapped = false))
            }

            val rewrapRes = enableBiometrics(
                BiometricPromptSpec(
                    title = "Update Biometric Unlock",
                    subtitle = "Bind your updated vault key to device security hardware"
                )
            )
            return when (rewrapRes) {
                is BiometricResult.Success -> {
                    Result.success(ChangeCredentialsResult(biometricsRewrapped = true))
                }
                BiometricResult.Cancelled -> {
                    Result.success(
                        ChangeCredentialsResult(
                            biometricsRewrapped = false,
                            biometricWarning = "Biometric re-wrap was cancelled; biometric unlock has been turned off."
                        )
                    )
                }
                BiometricResult.KeyPermanentlyInvalidated -> {
                    Result.success(
                        ChangeCredentialsResult(
                            biometricsRewrapped = false,
                            biometricWarning = "Biometric key was invalidated; biometric unlock has been turned off."
                        )
                    )
                }
                is BiometricResult.Lockout -> {
                    Result.success(
                        ChangeCredentialsResult(
                            biometricsRewrapped = false,
                            biometricWarning = "Biometric sensor is locked out; biometric unlock has been turned off."
                        )
                    )
                }
                is BiometricResult.HardwareUnavailable -> {
                    Result.success(
                        ChangeCredentialsResult(
                            biometricsRewrapped = false,
                            biometricWarning = "${rewrapRes.reason} Biometric unlock has been turned off."
                        )
                    )
                }
                is BiometricResult.Error -> {
                    Result.success(
                        ChangeCredentialsResult(
                            biometricsRewrapped = false,
                            biometricWarning = "Biometric re-wrap failed (${rewrapRes.message}); biometric unlock has been turned off."
                        )
                    )
                }
            }
        } catch (t: Throwable) {
            newCompositeKey?.close()
            return Result.failure(t)
        } finally {
            currentPassword?.close()
            currentSecretKey?.close()
            currentKeyFile?.close()
            newPassword.close()
            newSecretKey?.close()
            newKeyFile?.close()
        }
    }

    suspend fun enableBiometrics(
        promptInfo: BiometricPromptSpec = BiometricPromptSpec(
            title = "Enable Biometric Unlock",
            subtitle = "Bind vault key to device security hardware"
        )
    ): BiometricResult<HardwareSecurityTier> {
        val keyCopy = sessionMutex.withLock {
            val activeKey = activeCompositeKey ?: return BiometricResult.Error(-1, "Vault is locked.")
            SecretBytes.adopt(activeKey.copyBytes())
        }
        return try {
            when (
                val wrapRes = autoLockController.withSystemDialogExemption {
                    biometricManager.wrapDekWithBiometrics(keyCopy, promptInfo)
                }
            ) {
                is BiometricResult.Success -> {
                    sessionMutex.withLock {
                        val vault = activeVault
                        if (vault != null) {
                            activeHardwareTier = wrapRes.value.tier
                            publishUnlockedLocked(vault)
                        }
                    }
                    autoLockController.onUserInteraction()
                    BiometricResult.Success(wrapRes.value.tier)
                }
                is BiometricResult.Cancelled -> BiometricResult.Cancelled
                is BiometricResult.KeyPermanentlyInvalidated -> BiometricResult.KeyPermanentlyInvalidated
                is BiometricResult.HardwareUnavailable -> wrapRes
                is BiometricResult.Lockout -> wrapRes
                is BiometricResult.Error -> wrapRes
            }
        } finally {
            keyCopy.close()
        }
    }

    suspend fun disableBiometrics() {
        val alias = withContext(cryptoDispatcher) {
            val loadedAlias = biometricBlobStore.load()?.keyAlias ?: BiometricPromptSpec.DEFAULT_KEY_ALIAS
            biometricBlobStore.clear()
            loadedAlias
        }
        biometricManager.deleteHardwareKey(alias)
        sessionMutex.withLock {
            activeHardwareTier = null
            activeVault?.let { publishUnlockedLocked(it) }
        }
        autoLockController.onUserInteraction()
    }

    suspend fun updateAutoLockConfig(config: AutoLockConfig) {
        autoLockController.updateConfig(config)
        withContext(cryptoDispatcher) {
            autoLockConfigStore?.save(config)
        }
        sessionMutex.withLock {
            activeVault?.let { publishUnlockedLocked(it) }
        }
        autoLockController.onUserInteraction()
    }

    suspend fun exportEmergencyKitPdf(
        vaultName: String,
        secretKeyFormatted: SecretChars?,
        backupLocationHint: String = DEFAULT_BACKUP_LOCATION_HINT
    ): DocumentExportResult {
        val now = clockEpochSeconds()
        val suggestedName = BackupFileNaming.formatEmergencyKitFileName(now)
        val laneLabel = if (writeOptions.kdfParams.parallelism == 1) {
            "1 lane"
        } else {
            "${writeOptions.kdfParams.parallelism} lanes"
        }
        val kdfSummary = "Argon2id (${writeOptions.kdfParams.memoryKiB / 1024} MiB, " +
            "${writeOptions.kdfParams.iterations} iter, $laneLabel) \u2022 KDBX 4.1"
        val cleanHint = backupLocationHint.trim().ifEmpty { DEFAULT_BACKUP_LOCATION_HINT }
        val kitData = EmergencyKitData(
            vaultName = vaultName.trim().ifEmpty { "Personal Vault" },
            generatedDateIso = formatIsoDateFromFileName(suggestedName),
            kdfSummary = kdfSummary,
            secretKeyFormatted = secretKeyFormatted?.takeIf { !it.isDestroyed && it.size > 0 }
                ?.let { SecretChars.adopt(it.copyChars()) },
            backupLocationHint = cleanHint
        )
        return kitData.use { data ->
            autoLockController.withSystemDialogExemption {
                emergencyKitPdfExporter.exportPdf(data, suggestedName)
            }
        }
    }

    suspend fun exportEmergencyKitPdf(
        secretKeyToInclude: SecretChars? = null,
        backupLocationHint: String = DEFAULT_BACKUP_LOCATION_HINT
    ): DocumentExportResult {
        return try {
            val activeName = sessionMutex.withLock {
                activeVault?.meta?.databaseName
            } ?: return DocumentExportResult.Error("Vault must be unlocked to export Emergency Kit.")

            exportEmergencyKitPdf(
                vaultName = activeName,
                secretKeyFormatted = secretKeyToInclude,
                backupLocationHint = backupLocationHint
            )
        } finally {
            secretKeyToInclude?.close()
        }
    }

    suspend fun mutateAndSave(mutator: (Vault) -> Vault): Result<Unit> = sessionMutex.withLock {
        mutateAndSaveLocked(mutator)
    }

    private suspend fun mutateAndSaveLocked(mutator: (Vault) -> Vault): Result<Unit> {
        val currentVault = activeVault
            ?: return Result.failure(IllegalStateException("Vault is locked."))
        val compositeKey = activeCompositeKey
            ?: return Result.failure(IllegalStateException("No active composite key."))

        var updatedVault: Vault? = null
        return try {
            val mutated = withContext(cryptoDispatcher) {
                val nextVault = mutator(currentVault)
                updatedVault = nextVault
                VaultCredentials.fromCompositeKey(compositeKey).use { creds ->
                    val kdbxBytes = codec.write(nextVault, creds, writeOptions)
                    vaultStorage.writeAtomically(kdbxBytes) { written ->
                        codec.verifyContainerIntegrity(written, creds)
                    }
                }
                nextVault
            }
            currentVault.close()
            activeVault = mutated
            updatedVault = null
            vaultRevisionCounter++
            runCatching {
                withContext(NonCancellable + cryptoDispatcher) {
                    backupStateTracker.recordVaultMutation()
                }
            }
            publishUnlockedLocked(mutated)
            Result.success(Unit)
        } catch (t: Throwable) {
            updatedVault?.close()
            Result.failure(t)
        }
    }

    private fun isUnlockAbortedByLifecycle(startEpoch: Long): Boolean =
        autoLockController.securityEpoch != startEpoch ||
            (autoLockController.config.lockOnBackground &&
                autoLockController.config.backgroundGraceSeconds <= 0 &&
                autoLockController.isInBackground &&
                !autoLockController.isSystemDialogExempt)

    suspend fun pickKeyFileViaSaf(): KeyFileImportResult =
        autoLockController.withSystemDialogExemption {
            documentBridge.importKeyFile()
        }

    internal fun hasLiveSecretsInMemory(): Boolean =
        activeVault != null ||
            activeCompositeKey != null ||
            pendingRemoteVault != null ||
            pendingImportRawBytes != null

    internal fun hasPendingImportSecrets(): Boolean =
        pendingRemoteVault != null || pendingImportRawBytes != null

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
        wipePendingImportLocked()
        activeVault?.close()
        activeVault = null
        activeCompositeKey?.close()
        activeCompositeKey = null
        activeHardwareTier = null
    }

    private fun wipePendingImportLocked() {
        pendingRemoteVault?.close()
        pendingRemoteVault = null
        pendingImportRawBytes?.fill(0)
        pendingImportRawBytes = null
        pendingImportFileName = null
        pendingDiff = null
        pendingImportUiState = null
    }

    private fun publishUnlockedLocked(vault: Vault) {
        lastKnownVaultName = vault.meta.databaseName.takeIf { it.isNotBlank() }
        val genHistorySummary = vault.generatorHistory
            .sortedByDescending { it.createdAtEpochSeconds }
            .map { rec ->
                GeneratorHistoryItemSummary(
                    id = rec.id,
                    createdAtEpochSeconds = rec.createdAtEpochSeconds,
                    mode = rec.mode,
                    entropyBits = rec.entropyBits
                )
            }
        _state.value = VaultSessionState.Unlocked(
            vaultSnapshot = VaultUiSummary.fromVault(vault),
            backupState = backupStateTracker.state.value,
            hardwareTier = activeHardwareTier,
            autoLockConfig = autoLockController.config,
            generatorHistory = genHistorySummary,
            pendingImport = pendingImportUiState,
            vaultRevision = vaultRevisionCounter
        )
    }

    private fun buildLockedState(
        lastLockReason: LockReason?,
        biometricInvalidatedNotice: Boolean
    ): VaultSessionState.Locked {
        val wrapped = biometricBlobStore.load()
        return VaultSessionState.Locked(
            hasBiometricBlob = wrapped != null,
            biometricAvailability = biometricManager.checkAvailability(),
            lastLockReason = lastLockReason,
            biometricInvalidatedNotice = biometricInvalidatedNotice,
            hardwareTier = wrapped?.tier,
            vaultName = lastKnownVaultName
        )
    }

    private fun buildVaultEntryFromDraft(
        uuid: VaultUuid,
        draft: EntryDraft,
        nowEpochSeconds: Long
    ): VaultEntry {
        val cleanTags = draft.tags.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        val otpCopy = draft.otpUri?.takeIf { !it.isDestroyed && it.size > 0 }
            ?.let { SecretChars.adopt(it.copyChars()) }
        return VaultEntry(
            uuid = uuid,
            tags = cleanTags,
            times = VaultTimes.now(nowEpochSeconds),
            title = draft.title.trim(),
            username = draft.username.trim(),
            password = SecretChars.adopt(draft.password.copyChars()),
            url = draft.url.trim(),
            notes = draft.notes,
            otpUri = otpCopy,
            category = draft.category,
            customFields = buildCustomFieldMap(draft.customFields)
        )
    }

    private fun buildCustomFieldMap(drafts: List<CustomFieldDraft>): Map<String, FieldValue> {
        val map = linkedMapOf<String, FieldValue>()
        for (field in drafts) {
            val cleanName = field.name.trim()
            if (cleanName.isEmpty()) continue
            val value = when (field) {
                is CustomFieldDraft.Plain -> FieldValue.Plain(field.value)
                is CustomFieldDraft.Protected -> FieldValue.Protected(
                    SecretChars.adopt(field.value.copyChars())
                )
            }
            map.put(cleanName, value)?.close()
        }
        return map
    }

    private fun buildVaultDiffSummary(
        local: Vault,
        remote: Vault,
        diff: VaultDiff
    ): VaultDiffSummary {
        fun entryToDiffItem(vault: Vault, uuid: VaultUuid): DiffEntryItem {
            val e = vault.rootGroup.findEntry(uuid)
            return DiffEntryItem(
                uuid = uuid,
                title = e?.title?.ifBlank { "Untitled Entry" } ?: "Untitled Entry",
                username = e?.username.orEmpty(),
                lastModifiedEpochSeconds = e?.times?.lastModificationTime ?: 0L
            )
        }

        return VaultDiffSummary(
            remoteDatabaseName = remote.meta.databaseName.ifBlank { "Imported Vault" },
            addedEntries = diff.entriesOnlyInRemote.map { entryToDiffItem(remote, it) },
            updatedEntries = diff.fastForwardUpdates.map { entryToDiffItem(remote, it) },
            deletedEntries = diff.entriesDeletedRemotely.map { entryToDiffItem(local, it) },
            resurrectedEntries = diff.entriesResurrectedLocally.map { entryToDiffItem(local, it) },
            conflicts = diff.conflicts
        )
    }

    private fun formatIsoDateFromFileName(fileName: String): String {
        val stem = fileName.removeSuffix(".pdf")
        return if (stem.length >= 10) stem.takeLast(10) else "UTC"
    }

    companion object {
        const val DEFAULT_BACKUP_LOCATION_HINT: String = "Local Storage / USB / Cloud Drive"
    }
}
