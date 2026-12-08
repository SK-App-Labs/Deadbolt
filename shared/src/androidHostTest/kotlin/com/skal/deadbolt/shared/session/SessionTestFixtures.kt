package com.skal.deadbolt.shared.session

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.primitives.Argon2Params
import com.skal.deadbolt.core.crypto.primitives.Argon2Variant
import com.skal.deadbolt.core.platform.biometrics.BiometricAvailability
import com.skal.deadbolt.core.platform.biometrics.BiometricPromptSpec
import com.skal.deadbolt.core.platform.biometrics.BiometricResult
import com.skal.deadbolt.core.platform.biometrics.HardwareBiometricBackend
import com.skal.deadbolt.core.platform.biometrics.HardwareSecurityTier
import com.skal.deadbolt.core.platform.clipboard.PlatformClipboardBackend
import com.skal.deadbolt.core.platform.emergency.EmergencyKitData
import com.skal.deadbolt.core.platform.emergency.EmergencyKitPdfExporter
import com.skal.deadbolt.core.platform.security.AutoLockConfig
import com.skal.deadbolt.core.platform.security.AutoLockController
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
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers

internal val FAST_TEST_WRITE_OPTIONS: KdbxWriteOptions = KdbxWriteOptions(
    cipher = KdbxCipher.CHACHA20,
    compression = KdbxCompression.GZIP,
    kdfParams = Argon2Params(
        variant = Argon2Variant.ARGON2_ID,
        memoryKiB = 64,
        iterations = 1,
        parallelism = 1
    )
)

internal class MutableEpochClock(var nowEpochSeconds: Long = 1_750_000_000L) {
    operator fun invoke(): Long = nowEpochSeconds
    fun advanceBy(seconds: Long) {
        nowEpochSeconds += seconds
    }
}

internal class TestByteStore : AtomicByteStore {
    private var data: ByteArray? = null
    var failNextWrite: Boolean = false
    override fun exists(): Boolean = data != null
    override fun readAllBytes(): ByteArray? = data?.copyOf()
    override fun writeAtomic(bytes: ByteArray, verifyBeforeCommit: (ByteArray) -> Unit) {
        if (failNextWrite) {
            failNextWrite = false
            throw IllegalStateException("Simulated atomic storage I/O failure")
        }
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
}

internal class TestPrivateStorage : AppPrivateStorage {
    private val stores = mutableMapOf<String, TestByteStore>()
    override val vaultFilePath: String = "mem/deadbolt.kdbx"
    override val biometricDekBlobPath: String = "mem/biometric_dek.bin"
    override val backupStatePath: String = "mem/backup_state.bin"
    override fun createByteStore(filePath: String): AtomicByteStore =
        stores.getOrPut(filePath) { TestByteStore() }

    fun getVaultByteStore(): TestByteStore = stores.getOrPut(vaultFilePath) { TestByteStore() }

    fun getBackupStateByteStore(): TestByteStore = stores.getOrPut(backupStatePath) { TestByteStore() }
}

internal class TestBiometricBackend : HardwareBiometricBackend {
    val activeKeys = mutableSetOf<String>()
    var availability: BiometricAvailability = BiometricAvailability.READY
    var tierToReturn: HardwareSecurityTier = HardwareSecurityTier.STRONGBOX
    var wrapCalls: Int = 0
    var simulateCancelOnWrap: Boolean = false
    var simulateInvalidatedOnDecrypt: Boolean = false
    var wasExemptDuringLastPrompt: Boolean = false
    var autoLockObserver: (() -> Boolean)? = null

    override fun checkAvailability(): BiometricAvailability = availability

    override fun ensureKey(keyAlias: String, preferStrongBox: Boolean): HardwareSecurityTier {
        activeKeys.add(keyAlias)
        return tierToReturn
    }

    override suspend fun promptAndEncrypt(
        keyAlias: String,
        tier: HardwareSecurityTier,
        plaintext: ByteArray,
        promptInfo: BiometricPromptSpec
    ): BiometricResult<Pair<ByteArray, ByteArray>> {
        wrapCalls++
        wasExemptDuringLastPrompt = autoLockObserver?.invoke() ?: false
        if (simulateCancelOnWrap) return BiometricResult.Cancelled
        val iv = ByteArray(12) { 0x22 }
        val ct = ByteArray(plaintext.size + 16) { idx ->
            if (idx < plaintext.size) (plaintext[idx].toInt() xor 0x3C).toByte() else 0x6D
        }
        return BiometricResult.Success(iv to ct)
    }

    override suspend fun promptAndDecrypt(
        keyAlias: String,
        iv: ByteArray,
        ciphertextWithTag: ByteArray,
        promptInfo: BiometricPromptSpec
    ): BiometricResult<ByteArray> {
        wasExemptDuringLastPrompt = autoLockObserver?.invoke() ?: false
        if (simulateInvalidatedOnDecrypt) return BiometricResult.KeyPermanentlyInvalidated
        val plain = ByteArray(ciphertextWithTag.size - 16) { idx ->
            (ciphertextWithTag[idx].toInt() xor 0x3C).toByte()
        }
        return BiometricResult.Success(plain)
    }

    override fun deleteKey(keyAlias: String) {
        activeKeys.remove(keyAlias)
    }
}

internal class TestClipboardBackend : PlatformClipboardBackend {
    var lastSensitiveLabel: String? = null
    var lastSensitiveChars: CharArray? = null
    var lastPlainLabel: String? = null
    var lastPlainText: String? = null
    var cleared: Boolean = false

    override fun writeSensitive(label: String, chars: CharArray, ttlSeconds: Int) {
        lastSensitiveChars?.fill('\u0000')
        lastSensitiveLabel = label
        lastSensitiveChars = chars.copyOf()
        cleared = false
    }

    override fun writePlainText(label: String, text: String, ttlSeconds: Int) {
        lastPlainLabel = label
        lastPlainText = text
        cleared = false
    }

    override fun clear() {
        lastSensitiveChars?.fill('\u0000')
        lastSensitiveChars = null
        lastPlainText = null
        cleared = true
    }
}

internal class TestDocumentBridge : VaultDocumentBridge {
    var lastExportedBytes: ByteArray? = null
    var lastSuggestedFileName: String? = null
    var nextImportResult: DocumentImportResult = DocumentImportResult.Cancelled
    var nextKeyFileResult: KeyFileImportResult = KeyFileImportResult.Cancelled
    var nextAttachmentImportResult: AttachmentImportResult = AttachmentImportResult.Cancelled
    var lastExportedAttachmentName: String? = null
    var lastExportedAttachmentBytes: ByteArray? = null
    var wasExemptDuringLastCall: Boolean = false
    var autoLockObserver: (() -> Boolean)? = null

    override suspend fun exportEncryptedVault(
        suggestedFileName: String,
        payload: ByteArray
    ): DocumentExportResult {
        wasExemptDuringLastCall = autoLockObserver?.invoke() ?: false
        lastSuggestedFileName = suggestedFileName
        lastExportedBytes = payload.copyOf()
        return DocumentExportResult.Success(
            displayName = suggestedFileName,
            bytesWritten = payload.size.toLong()
        )
    }

    override suspend fun importEncryptedVault(maxBytes: Int): DocumentImportResult {
        wasExemptDuringLastCall = autoLockObserver?.invoke() ?: false
        return nextImportResult
    }

    override suspend fun importKeyFile(maxBytes: Int): KeyFileImportResult {
        wasExemptDuringLastCall = autoLockObserver?.invoke() ?: false
        return nextKeyFileResult
    }

    override suspend fun importAttachment(maxBytes: Int): AttachmentImportResult {
        wasExemptDuringLastCall = autoLockObserver?.invoke() ?: false
        return nextAttachmentImportResult
    }

    override suspend fun exportAttachment(
        suggestedFileName: String,
        payload: SecretBytes
    ): DocumentExportResult {
        wasExemptDuringLastCall = autoLockObserver?.invoke() ?: false
        lastExportedAttachmentBytes?.fill(0)
        lastExportedAttachmentName = suggestedFileName
        val copied = payload.useBytes { it.copyOf() }
        lastExportedAttachmentBytes = copied
        return DocumentExportResult.Success(
            displayName = suggestedFileName,
            bytesWritten = copied.size.toLong()
        )
    }
}

internal class TestPdfExporter : EmergencyKitPdfExporter {
    var lastVaultName: String? = null
    var lastKdfSummary: String? = null
    var lastBackupHint: String? = null
    var lastHadSecretKey: Boolean = false
    var lastSecretKeyFormattedSnapshot: String? = null
    var lastCapturedKitData: EmergencyKitData? = null
    var wasExemptDuringExport: Boolean = false
    var autoLockObserver: (() -> Boolean)? = null

    override suspend fun exportPdf(
        data: EmergencyKitData,
        suggestedFileName: String
    ): DocumentExportResult {
        wasExemptDuringExport = autoLockObserver?.invoke() ?: false
        lastVaultName = data.vaultName
        lastKdfSummary = data.kdfSummary
        lastBackupHint = data.backupLocationHint
        lastHadSecretKey = data.secretKeyFormatted != null
        lastSecretKeyFormattedSnapshot = data.secretKeyFormatted?.useChars { it.concatToString() }
        lastCapturedKitData = data
        return DocumentExportResult.Success(
            displayName = suggestedFileName,
            bytesWritten = 2048L
        )
    }
}

internal data class TestHarness(
    val container: DeadboltAppContainer,
    val storage: TestPrivateStorage,
    val biometrics: TestBiometricBackend,
    val clipboard: TestClipboardBackend,
    val documents: TestDocumentBridge,
    val pdfExporter: TestPdfExporter,
    val autoLock: AutoLockController,
    val clock: MutableEpochClock
)

internal fun buildTestHarness(
    scope: CoroutineScope,
    storage: TestPrivateStorage = TestPrivateStorage(),
    clock: MutableEpochClock = MutableEpochClock(),
    cryptoDispatcher: CoroutineDispatcher = Dispatchers.Unconfined
): TestHarness {
    val autoLock = AutoLockController(scope, AutoLockConfig())
    val biometrics = TestBiometricBackend().apply {
        autoLockObserver = { autoLock.isSystemDialogExempt }
    }
    val clipboard = TestClipboardBackend()
    val documents = TestDocumentBridge().apply {
        autoLockObserver = { autoLock.isSystemDialogExempt }
    }
    val pdfExporter = TestPdfExporter().apply {
        autoLockObserver = { autoLock.isSystemDialogExempt }
    }
    val container = DeadboltAppContainer.build(
        appScope = scope,
        privateStorage = storage,
        biometricBackend = biometrics,
        clipboardBackend = clipboard,
        documentBridge = documents,
        emergencyKitPdfExporter = pdfExporter,
        autoLockController = autoLock,
        cryptoDispatcher = cryptoDispatcher,
        writeOptions = FAST_TEST_WRITE_OPTIONS,
        clockEpochSeconds = clock::invoke
    )
    return TestHarness(
        container = container,
        storage = storage,
        biometrics = biometrics,
        clipboard = clipboard,
        documents = documents,
        pdfExporter = pdfExporter,
        autoLock = autoLock,
        clock = clock
    )
}
