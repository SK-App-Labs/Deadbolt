package com.skal.deadbolt.shared.session

import com.skal.deadbolt.core.crypto.envelope.SecretKey128
import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.primitives.Argon2Params
import com.skal.deadbolt.core.crypto.primitives.Argon2Variant
import com.skal.deadbolt.core.platform.biometrics.BiometricAvailability
import com.skal.deadbolt.core.platform.biometrics.BiometricPromptSpec
import com.skal.deadbolt.core.platform.biometrics.BiometricResult
import com.skal.deadbolt.core.platform.biometrics.HardwareBiometricBackend
import com.skal.deadbolt.core.platform.biometrics.HardwareSecurityTier
import com.skal.deadbolt.core.platform.clipboard.ClipboardState
import com.skal.deadbolt.core.platform.clipboard.PlatformClipboardBackend
import com.skal.deadbolt.core.platform.emergency.EmergencyKitData
import com.skal.deadbolt.core.platform.emergency.EmergencyKitPdfExporter
import com.skal.deadbolt.core.platform.security.AutoLockConfig
import com.skal.deadbolt.core.platform.security.AutoLockController
import com.skal.deadbolt.core.platform.security.LockReason
import com.skal.deadbolt.core.platform.storage.AppPrivateStorage
import com.skal.deadbolt.core.platform.storage.AtomicByteStore
import com.skal.deadbolt.core.platform.storage.AttachmentImportResult
import com.skal.deadbolt.core.platform.storage.DocumentExportResult
import com.skal.deadbolt.core.platform.storage.DocumentImportResult
import com.skal.deadbolt.core.platform.storage.KeyFileImportResult
import com.skal.deadbolt.core.platform.storage.VaultDocumentBridge
import com.skal.deadbolt.core.vault.kdbx.KdbxCipher
import com.skal.deadbolt.core.vault.kdbx.KdbxCompression
import com.skal.deadbolt.core.vault.kdbx.KdbxWriteOptions
import com.skal.deadbolt.core.vault.model.EntryCategory
import com.skal.deadbolt.core.vault.model.VaultEntry
import com.skal.deadbolt.core.vault.model.VaultTimes
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.ops.VaultMutator
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest

@OptIn(ExperimentalCoroutinesApi::class)
class VaultSessionManagerTest {

    private val fastWriteOptions = KdbxWriteOptions(
        cipher = KdbxCipher.CHACHA20,
        compression = KdbxCompression.GZIP,
        kdfParams = Argon2Params(
            variant = Argon2Variant.ARGON2_ID,
            memoryKiB = 64,
            iterations = 1,
            parallelism = 1
        )
    )

    private fun buildContainer(
        scope: CoroutineScope,
        biometricBackend: FakeBiometricBackend = FakeBiometricBackend(),
        clipboardBackend: FakeClipboardBackend = FakeClipboardBackend(),
        documentBridge: FakeDocumentBridge = FakeDocumentBridge(),
        pdfExporter: FakePdfExporter = FakePdfExporter(),
        autoLockController: AutoLockController = AutoLockController(scope, AutoLockConfig())
    ): DeadboltAppContainer {
        val storage = InMemoryAppPrivateStorage()
        return DeadboltAppContainer.build(
            appScope = scope,
            privateStorage = storage,
            biometricBackend = biometricBackend,
            clipboardBackend = clipboardBackend,
            documentBridge = documentBridge,
            emergencyKitPdfExporter = pdfExporter,
            autoLockController = autoLockController,
            cryptoDispatcher = Dispatchers.Unconfined,
            writeOptions = fastWriteOptions,
            clockEpochSeconds = { 1_750_000_000L }
        )
    }

    @Test
    fun createLockUnlockBiometricsMutateExportLifecycle() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val appScope = CoroutineScope(SupervisorJob() + dispatcher)
        val bioBackend = FakeBiometricBackend()
        val clipBackend = FakeClipboardBackend()
        val docBridge = FakeDocumentBridge()
        val pdfExporter = FakePdfExporter()
        val autoLock = AutoLockController(appScope, AutoLockConfig())

        try {
            val container = buildContainer(
                scope = appScope,
                biometricBackend = bioBackend,
                clipboardBackend = clipBackend,
                documentBridge = docBridge,
                pdfExporter = pdfExporter,
                autoLockController = autoLock
            )
            val manager = container.sessionManager

            // 1. Fresh install starts in NeedsOnboarding with zero RAM secrets
            assertIs<VaultSessionState.NeedsOnboarding>(manager.state.value)
            assertFalse(manager.hasLiveSecretsInMemory())

            // 2. Create vault with Master Password + SecretKey128 + Biometrics & export Emergency Kit PDF
            val pwCreate = SecretChars.wrapCopy("correct horse battery staple".toCharArray())
            val secretKey = SecretKey128.generate()
            val secretKeyCopy = SecretBytes.adopt(secretKey.copyBytes())
            val kitRes = SecretKey128.format(secretKey).use { formatted ->
                manager.exportEmergencyKitPdf("Work & Home", formatted)
            }
            assertIs<DocumentExportResult.Success>(kitRes)
            assertEquals("Work & Home", pdfExporter.lastVaultName)

            val created = manager.createVault(
                vaultName = "Work & Home",
                masterPassword = pwCreate,
                secretKey128 = secretKey,
                enableBiometrics = true
            )
            assertTrue(created.isSuccess)
            assertTrue(pwCreate.isDestroyed)
            assertTrue(secretKey.isDestroyed)
            assertTrue(manager.hasLiveSecretsInMemory())

            val unlocked1 = assertIs<VaultSessionState.Unlocked>(manager.state.value)
            assertEquals("Work & Home", unlocked1.vaultSnapshot.databaseName)
            assertEquals(HardwareSecurityTier.STRONGBOX, unlocked1.hardwareTier)
            assertEquals(1, unlocked1.backupState.changesSinceLastExport)
            assertNotNull(container.biometricBlobStore.load())

            // 3. Mutate vault to add an entry, verify password stays redacted in UI state
            val entryId = VaultUuid.random()
            val newEntry = VaultEntry(
                uuid = entryId,
                times = VaultTimes.now(1_750_000_000L),
                title = "GitHub",
                username = "alice@example.com",
                password = SecretChars.wrapCopy("S3cur3-P@ss!".toCharArray()),
                url = "https://github.com",
                category = EntryCategory.LOGIN
            )
            val mutateRes = try {
                manager.mutateAndSave { vault ->
                    VaultMutator.addEntry(vault, newEntry, nowEpochSeconds = 1_750_000_010L)
                }
            } finally {
                newEntry.close()
            }
            assertTrue(mutateRes.isSuccess)

            val unlocked2 = assertIs<VaultSessionState.Unlocked>(manager.state.value)
            assertEquals(1, unlocked2.vaultSnapshot.entryCount)
            assertEquals("GitHub", unlocked2.vaultSnapshot.entries.single().title)
            assertEquals(2, unlocked2.backupState.changesSinceLastExport)

            // Copy password -> clipboard active; scoped password accessor works
            assertTrue(manager.copyEntryPassword(entryId))
            assertEquals("S3cur3-P@ss!", clipBackend.lastWrittenChars?.concatToString())
            assertIs<ClipboardState.Active>(container.secureClipboard.state.value)
            val pwLen = manager.withEntryPassword(entryId) { sc -> sc.size }
            assertEquals(12, pwLen)

            // 4. Lock wipes secrets & clipboard and transitions to Locked
            manager.lockNow(LockReason.USER_MANUAL)
            assertFalse(manager.hasLiveSecretsInMemory())
            assertTrue(clipBackend.cleared)
            assertIs<ClipboardState.Idle>(container.secureClipboard.state.value)
            val locked = assertIs<VaultSessionState.Locked>(manager.state.value)
            assertTrue(locked.hasBiometricBlob)
            assertNull(manager.withEntryPassword(entryId) { it.size })

            // 5. Wrong credentials fail cleanly without unlocking
            val wrongOutcome = manager.unlockWithCredentials(
                masterPassword = SecretChars.wrapCopy("wrong password".toCharArray()),
                secretKey128 = SecretBytes.adopt(secretKeyCopy.copyBytes())
            )
            assertEquals(UnlockOutcome.WrongCredentials, wrongOutcome)
            assertFalse(manager.hasLiveSecretsInMemory())
            assertIs<VaultSessionState.Locked>(manager.state.value)

            // 6. Biometric unlock works using wrapped 32-byte composite key (without password!)
            val bioOutcome = manager.unlockWithBiometrics()
            assertEquals(UnlockOutcome.Success, bioOutcome)
            assertTrue(manager.hasLiveSecretsInMemory())
            val unlocked3 = assertIs<VaultSessionState.Unlocked>(manager.state.value)
            assertEquals(1, unlocked3.vaultSnapshot.entryCount)

            // 7. Export backup via SAF resets changesSinceLastExport and records filename
            val exportRes = manager.exportBackupViaSaf()
            assertIs<DocumentExportResult.Success>(exportRes)
            assertTrue((docBridge.lastExportedBytes?.size ?: 0) > 0)
            runCurrent()
            val unlockedAfterExport = assertIs<VaultSessionState.Unlocked>(manager.state.value)
            assertEquals(0, unlockedAfterExport.backupState.changesSinceLastExport)
            assertEquals("deadbolt-backup.kdbx", unlockedAfterExport.backupState.lastExportFileName)

            // 8. Backgrounding auto-locks immediately and wipes active secrets
            autoLock.onAppBackgrounded()
            runCurrent()
            assertFalse(manager.hasLiveSecretsInMemory())
            val lockedByBg = assertIs<VaultSessionState.Locked>(manager.state.value)
            assertEquals(LockReason.BACKGROUNDED, lockedByBg.lastLockReason)

            // User returns to foreground before attempting unlock again
            autoLock.onAppForegrounded()

            // 9. Biometric key invalidation clears stored blob + raises notice
            bioBackend.simulateInvalidatedOnDecrypt = true
            val invOutcome = manager.unlockWithBiometrics()
            assertEquals(UnlockOutcome.BiometricInvalidated, invOutcome)
            runCurrent()
            assertFalse(manager.hasLiveSecretsInMemory())
            val lockedInvalidated = assertIs<VaultSessionState.Locked>(manager.state.value)
            assertFalse(lockedInvalidated.hasBiometricBlob)
            assertTrue(lockedInvalidated.biometricInvalidatedNotice)
            assertNull(container.biometricBlobStore.load())

            // 10. Manual credentials unlock still recovers vault after biometric invalidation
            val recoveryOutcome = manager.unlockWithCredentials(
                masterPassword = SecretChars.wrapCopy("correct horse battery staple".toCharArray()),
                secretKey128 = secretKeyCopy
            )
            assertEquals(UnlockOutcome.Success, recoveryOutcome)
            val recovered = assertIs<VaultSessionState.Unlocked>(manager.state.value)
            assertEquals("GitHub", recovered.vaultSnapshot.entries.single().title)
        } finally {
            appScope.cancel()
        }
    }

    @Test
    fun importInitialVaultRejectsCorruptFileAndAcceptsValidKdbx() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val appScope = CoroutineScope(SupervisorJob() + dispatcher)
        val docBridge = FakeDocumentBridge()

        try {
            val sourceContainer = buildContainer(scope = appScope, documentBridge = docBridge)
            val pw = SecretChars.wrapCopy("import-master-pw".toCharArray())
            assertTrue(sourceContainer.sessionManager.createVault("Imported", pw).isSuccess)
            assertIs<DocumentExportResult.Success>(sourceContainer.sessionManager.exportBackupViaSaf())
            val validKdbxBytes = docBridge.lastExportedBytes!!.copyOf()

            val targetBridge = FakeDocumentBridge()
            val targetContainer = buildContainer(scope = appScope, documentBridge = targetBridge)
            val targetManager = targetContainer.sessionManager
            assertIs<VaultSessionState.NeedsOnboarding>(targetManager.state.value)

            // Reject invalid non-KDBX payload
            targetBridge.nextImportResult = DocumentImportResult.Success("fake.kdbx", "not-kdbx".encodeToByteArray())
            val badRes = targetManager.importInitialVaultViaSaf()
            assertTrue(badRes.isFailure)
            assertIs<VaultSessionState.NeedsOnboarding>(targetManager.state.value)

            // Accept valid KDBX payload -> transitions to Locked and unlocks with original password
            targetBridge.nextImportResult = DocumentImportResult.Success("backup.kdbx", validKdbxBytes)
            val goodRes = targetManager.importInitialVaultViaSaf()
            assertTrue(goodRes.isSuccess)
            assertIs<VaultSessionState.Locked>(targetManager.state.value)

            val unlock = targetManager.unlockWithCredentials(
                SecretChars.wrapCopy("import-master-pw".toCharArray())
            )
            assertEquals(UnlockOutcome.Success, unlock)
            val unlocked = assertIs<VaultSessionState.Unlocked>(targetManager.state.value)
            assertEquals("Imported", unlocked.vaultSnapshot.databaseName)

            // Reject import when a vault already exists (must not overwrite active vault)
            targetBridge.nextImportResult = DocumentImportResult.Success("second.kdbx", validKdbxBytes)
            val duplicateImport = targetManager.importInitialVaultViaSaf()
            assertTrue(duplicateImport.isFailure)
            assertIs<VaultSessionState.Unlocked>(targetManager.state.value)
        } finally {
            appScope.cancel()
        }
    }

    private class InMemoryByteStore : AtomicByteStore {
        private var data: ByteArray? = null
        override fun readAllBytes(): ByteArray? = data?.copyOf()
        override fun writeAtomic(bytes: ByteArray, verifyBeforeCommit: (ByteArray) -> Unit) {
            val copy = bytes.copyOf()
            try {
                verifyBeforeCommit(copy)
            } finally {
                copy.fill(0)
            }
            data = bytes.copyOf()
        }
        override fun delete() {
            data?.fill(0)
            data = null
        }
        override fun exists(): Boolean = data != null
    }

    private class InMemoryAppPrivateStorage : AppPrivateStorage {
        private val stores = mutableMapOf<String, InMemoryByteStore>()
        override val vaultFilePath: String = "mem/deadbolt.kdbx"
        override val biometricDekBlobPath: String = "mem/biometric_dek.bin"
        override val backupStatePath: String = "mem/backup_state.bin"
        override fun createByteStore(filePath: String): AtomicByteStore =
            stores.getOrPut(filePath) { InMemoryByteStore() }
    }

    private class FakeBiometricBackend : HardwareBiometricBackend {
        private val keys = mutableSetOf<String>()
        var simulateInvalidatedOnDecrypt: Boolean = false

        override fun checkAvailability(): BiometricAvailability = BiometricAvailability.READY

        override fun ensureKey(keyAlias: String, preferStrongBox: Boolean): HardwareSecurityTier {
            keys.add(keyAlias)
            return HardwareSecurityTier.STRONGBOX
        }

        override suspend fun promptAndEncrypt(
            keyAlias: String,
            tier: HardwareSecurityTier,
            plaintext: ByteArray,
            promptInfo: BiometricPromptSpec
        ): BiometricResult<Pair<ByteArray, ByteArray>> {
            val iv = ByteArray(12) { 0x11 }
            val ct = ByteArray(plaintext.size + 16) { idx ->
                if (idx < plaintext.size) (plaintext[idx].toInt() xor 0x5A).toByte() else 0x7E
            }
            return BiometricResult.Success(iv to ct)
        }

        override suspend fun promptAndDecrypt(
            keyAlias: String,
            iv: ByteArray,
            ciphertextWithTag: ByteArray,
            promptInfo: BiometricPromptSpec
        ): BiometricResult<ByteArray> {
            if (simulateInvalidatedOnDecrypt) {
                return BiometricResult.KeyPermanentlyInvalidated
            }
            val plain = ByteArray(ciphertextWithTag.size - 16) { idx ->
                (ciphertextWithTag[idx].toInt() xor 0x5A).toByte()
            }
            return BiometricResult.Success(plain)
        }

        override fun deleteKey(keyAlias: String) {
            keys.remove(keyAlias)
        }
    }

    private class FakeClipboardBackend : PlatformClipboardBackend {
        var lastWrittenChars: CharArray? = null
        var cleared: Boolean = false

        override fun writeSensitive(label: String, chars: CharArray, ttlSeconds: Int) {
            lastWrittenChars?.fill('\u0000')
            lastWrittenChars = chars.copyOf()
            cleared = false
        }

        override fun writePlainText(label: String, text: String, ttlSeconds: Int) {
            cleared = false
        }

        override fun clear() {
            lastWrittenChars?.fill('\u0000')
            lastWrittenChars = null
            cleared = true
        }
    }

    private class FakeDocumentBridge : VaultDocumentBridge {
        var lastExportedBytes: ByteArray? = null
        var nextImportResult: DocumentImportResult = DocumentImportResult.Cancelled

        override suspend fun exportEncryptedVault(
            suggestedFileName: String,
            payload: ByteArray
        ): DocumentExportResult {
            lastExportedBytes = payload.copyOf()
            return DocumentExportResult.Success(
                displayName = "deadbolt-backup.kdbx",
                bytesWritten = payload.size.toLong()
            )
        }

        override suspend fun importEncryptedVault(maxBytes: Int): DocumentImportResult =
            nextImportResult

        override suspend fun importKeyFile(maxBytes: Int): KeyFileImportResult =
            KeyFileImportResult.Cancelled

        override suspend fun importAttachment(maxBytes: Int): AttachmentImportResult =
            AttachmentImportResult.Cancelled

        override suspend fun exportAttachment(
            suggestedFileName: String,
            payload: SecretBytes
        ): DocumentExportResult = DocumentExportResult.Cancelled
    }

    private class FakePdfExporter : EmergencyKitPdfExporter {
        var lastVaultName: String? = null
        override suspend fun exportPdf(
            data: EmergencyKitData,
            suggestedFileName: String
        ): DocumentExportResult {
            lastVaultName = data.vaultName
            return DocumentExportResult.Success(
                displayName = suggestedFileName,
                bytesWritten = 1024L
            )
        }
    }
}
