package com.skal.deadbolt.shared.di

import com.skal.deadbolt.core.generator.SecretGenerator
import com.skal.deadbolt.core.platform.biometrics.AtomicBiometricBlobStore
import com.skal.deadbolt.core.platform.biometrics.BiometricBlobStore
import com.skal.deadbolt.core.platform.biometrics.BiometricDekCoordinator
import com.skal.deadbolt.core.platform.biometrics.HardwareBiometricBackend
import com.skal.deadbolt.core.platform.biometrics.HardwareBiometricManager
import com.skal.deadbolt.core.platform.clipboard.PlatformClipboardBackend
import com.skal.deadbolt.core.platform.clipboard.SecureClipboard
import com.skal.deadbolt.core.platform.emergency.EmergencyKitPdfExporter
import com.skal.deadbolt.core.platform.security.AutoLockConfig
import com.skal.deadbolt.core.platform.security.AutoLockController
import com.skal.deadbolt.core.platform.storage.AppPrivateStorage
import com.skal.deadbolt.core.platform.storage.AtomicByteStore
import com.skal.deadbolt.core.platform.storage.BackupStateTracker
import com.skal.deadbolt.core.platform.storage.VaultDocumentBridge
import com.skal.deadbolt.core.vault.VaultStorageException
import com.skal.deadbolt.core.vault.kdbx.KdbxCodec
import com.skal.deadbolt.core.vault.kdbx.KdbxWriteOptions
import com.skal.deadbolt.core.vault.storage.AtomicFileStorage
import com.skal.deadbolt.shared.currentEpochSeconds
import com.skal.deadbolt.shared.session.AutoLockConfigStore
import com.skal.deadbolt.shared.session.VaultSessionManager
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers

/**
 * Bridges `:core:platform`'s [AtomicByteStore] to `:core:vault`'s [AtomicFileStorage] inside `:shared`,
 * preserving strict module isolation between `:core:vault` and `:core:platform`.
 */
class ByteStoreVaultStorage(
    private val store: AtomicByteStore
) : AtomicFileStorage {

    override fun exists(): Boolean = store.exists()

    override fun readBytes(): ByteArray =
        store.readAllBytes() ?: throw VaultStorageException("Vault file does not exist.")

    override fun writeAtomically(
        bytes: ByteArray,
        verifyWritten: (ByteArray) -> Unit
    ) {
        try {
            store.writeAtomic(bytes, verifyBeforeCommit = verifyWritten)
        } catch (t: Throwable) {
            if (t is VaultStorageException) throw t
            throw VaultStorageException("Atomic vault write failed: ${t.message}", t)
        }
    }

    override fun deleteIfExists(): Boolean {
        val existed = store.exists()
        store.delete()
        return existed
    }
}

/**
 * Manual, reflection-free application dependency graph wired per platform.
 */
class DeadboltAppContainer(
    val appScope: CoroutineScope,
    val privateStorage: AppPrivateStorage,
    val autoLockController: AutoLockController,
    val autoLockConfigStore: AutoLockConfigStore,
    val secureClipboard: SecureClipboard,
    val biometricBlobStore: BiometricBlobStore,
    val biometricManager: HardwareBiometricManager,
    val documentBridge: VaultDocumentBridge,
    val emergencyKitPdfExporter: EmergencyKitPdfExporter,
    val backupStateTracker: BackupStateTracker,
    val secretGenerator: SecretGenerator,
    val sessionManager: VaultSessionManager
) {
    companion object {
        fun build(
            appScope: CoroutineScope,
            privateStorage: AppPrivateStorage,
            biometricBackend: HardwareBiometricBackend,
            clipboardBackend: PlatformClipboardBackend,
            documentBridge: VaultDocumentBridge,
            emergencyKitPdfExporter: EmergencyKitPdfExporter,
            autoLockController: AutoLockController = AutoLockController(appScope, AutoLockConfig()),
            cryptoDispatcher: CoroutineDispatcher = Dispatchers.Default,
            writeOptions: KdbxWriteOptions = KdbxWriteOptions(),
            clockEpochSeconds: () -> Long = ::currentEpochSeconds
        ): DeadboltAppContainer {
            val autoLockConfigPath = AutoLockConfigStore.deriveSiblingPath(privateStorage.backupStatePath)
            val autoLockConfigByteStore = privateStorage.createByteStore(autoLockConfigPath)
            val autoLockConfigStore = AutoLockConfigStore(autoLockConfigByteStore)
            if (autoLockConfigByteStore.exists()) {
                autoLockController.updateConfig(autoLockConfigStore.load())
            }

            val secureClipboard = SecureClipboard(clipboardBackend, appScope)
            val biometricBlobStore = AtomicBiometricBlobStore(
                privateStorage.createByteStore(privateStorage.biometricDekBlobPath)
            )
            val biometricManager = BiometricDekCoordinator(biometricBackend, biometricBlobStore)
            val backupStateTracker = BackupStateTracker(
                privateStorage.createByteStore(privateStorage.backupStatePath)
            )
            val vaultStorage = ByteStoreVaultStorage(
                privateStorage.createByteStore(privateStorage.vaultFilePath)
            )
            val codec = KdbxCodec()
            val secretGenerator = SecretGenerator(clockEpochSeconds = clockEpochSeconds)
            val sessionManager = VaultSessionManager(
                vaultStorage = vaultStorage,
                codec = codec,
                biometricManager = biometricManager,
                biometricBlobStore = biometricBlobStore,
                documentBridge = documentBridge,
                emergencyKitPdfExporter = emergencyKitPdfExporter,
                backupStateTracker = backupStateTracker,
                secureClipboard = secureClipboard,
                autoLockController = autoLockController,
                scope = appScope,
                autoLockConfigStore = autoLockConfigStore,
                cryptoDispatcher = cryptoDispatcher,
                writeOptions = writeOptions,
                clockEpochSeconds = clockEpochSeconds
            )

            return DeadboltAppContainer(
                appScope = appScope,
                privateStorage = privateStorage,
                autoLockController = autoLockController,
                autoLockConfigStore = autoLockConfigStore,
                secureClipboard = secureClipboard,
                biometricBlobStore = biometricBlobStore,
                biometricManager = biometricManager,
                documentBridge = documentBridge,
                emergencyKitPdfExporter = emergencyKitPdfExporter,
                backupStateTracker = backupStateTracker,
                secretGenerator = secretGenerator,
                sessionManager = sessionManager
            )
        }
    }
}
