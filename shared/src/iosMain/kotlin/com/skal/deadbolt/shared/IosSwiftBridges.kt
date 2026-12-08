@file:OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)

package com.skal.deadbolt.shared

import com.skal.deadbolt.core.crypto.IosCryptoBridge
import com.skal.deadbolt.core.crypto.SwiftCryptoDelegate
import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.platform.IosPlatformBridge
import com.skal.deadbolt.core.platform.biometrics.BiometricAvailability
import com.skal.deadbolt.core.platform.biometrics.BiometricPromptSpec
import com.skal.deadbolt.core.platform.biometrics.BiometricResult
import com.skal.deadbolt.core.platform.biometrics.HardwareBiometricBackend
import com.skal.deadbolt.core.platform.biometrics.HardwareSecurityTier
import com.skal.deadbolt.core.platform.emergency.EmergencyKitData
import com.skal.deadbolt.core.platform.emergency.EmergencyKitPdfExporter
import com.skal.deadbolt.core.platform.storage.AttachmentImportResult
import com.skal.deadbolt.core.platform.storage.DocumentExportResult
import com.skal.deadbolt.core.platform.storage.DocumentImportResult
import com.skal.deadbolt.core.platform.storage.KeyFileImportResult
import com.skal.deadbolt.core.platform.storage.VaultDocumentBridge
import kotlinx.cinterop.BetaInteropApi
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.usePinned
import kotlinx.coroutines.suspendCancellableCoroutine
import platform.Foundation.NSData
import platform.Foundation.NSMutableData
import platform.Foundation.appendBytes
import platform.Foundation.create
import platform.posix.memcpy
import platform.posix.memset
import kotlin.coroutines.resume

enum class SwiftBiometricStatus {
    SUCCESS,
    CANCELLED,
    KEY_PERMANENTLY_INVALIDATED,
    HARDWARE_UNAVAILABLE,
    LOCKOUT_TEMPORARY,
    LOCKOUT_PERMANENT,
    ERROR
}

class SwiftEnsureKeyResult(
    val tier: HardwareSecurityTier?,
    val errorMessage: String? = null
)

class SwiftBiometricOpResult(
    val status: SwiftBiometricStatus,
    val iv: NSMutableData? = null,
    val data: NSMutableData? = null,
    val errorCode: Int = 0,
    val message: String? = null
)

interface SwiftBiometricDelegate {
    fun checkAvailability(): BiometricAvailability

    fun ensureKey(keyAlias: String, preferStrongBox: Boolean): SwiftEnsureKeyResult

    fun promptAndEncrypt(
        keyAlias: String,
        tier: HardwareSecurityTier,
        plaintext: NSMutableData,
        title: String,
        subtitle: String?,
        negativeButtonText: String,
        completion: (SwiftBiometricOpResult) -> Unit
    )

    fun promptAndDecrypt(
        keyAlias: String,
        iv: NSData,
        ciphertextWithTag: NSData,
        title: String,
        subtitle: String?,
        negativeButtonText: String,
        completion: (SwiftBiometricOpResult) -> Unit
    )

    fun deleteKey(keyAlias: String)
}

enum class SwiftDocumentStatus {
    SUCCESS,
    CANCELLED,
    FILE_TOO_LARGE,
    ERROR
}

class SwiftDocumentOpResult(
    val status: SwiftDocumentStatus,
    val displayName: String? = null,
    val bytesWritten: Long = 0L,
    val data: NSMutableData? = null,
    val maxBytes: Int = 0,
    val message: String? = null
)

interface SwiftDocumentDelegate {
    fun exportEncryptedVault(
        suggestedFileName: String,
        payload: NSData,
        completion: (SwiftDocumentOpResult) -> Unit
    )

    fun importEncryptedVault(
        maxBytes: Int,
        completion: (SwiftDocumentOpResult) -> Unit
    )

    fun importKeyFile(
        maxBytes: Int,
        completion: (SwiftDocumentOpResult) -> Unit
    )

    fun importAttachment(
        maxBytes: Int,
        completion: (SwiftDocumentOpResult) -> Unit
    )

    fun exportAttachment(
        suggestedFileName: String,
        payload: NSMutableData,
        completion: (SwiftDocumentOpResult) -> Unit
    )
}

interface SwiftEmergencyPdfDelegate {
    fun exportPdf(
        vaultName: String,
        generatedDateIso: String,
        kdfSummary: String,
        secretKeyFormattedUtf8: NSMutableData?,
        backupLocationHint: String,
        suggestedFileName: String,
        completion: (SwiftDocumentOpResult) -> Unit
    )
}

/**
 * Registers all native Swift crypto and platform delegates on [IosCryptoBridge] and
 * [IosPlatformBridge] using `NSData` / `NSMutableData` buffers with deterministic zeroization.
 */
object DeadboltIosBridgeRegistry {

    fun register(
        crypto: SwiftCryptoDelegate,
        biometrics: SwiftBiometricDelegate,
        documents: SwiftDocumentDelegate,
        emergencyPdf: SwiftEmergencyPdfDelegate
    ) {
        IosCryptoBridge.registerCrypto(crypto)

        IosPlatformBridge.biometricBackend = BiometricBackendAdapter(biometrics)
        IosPlatformBridge.documentBridge = DocumentBridgeAdapter(documents)
        IosPlatformBridge.emergencyKitPdfExporter = EmergencyPdfAdapter(emergencyPdf)
    }

    private class BiometricBackendAdapter(
        private val delegate: SwiftBiometricDelegate
    ) : HardwareBiometricBackend {
        override fun checkAvailability(): BiometricAvailability = delegate.checkAvailability()

        override fun ensureKey(keyAlias: String, preferStrongBox: Boolean): HardwareSecurityTier {
            val result = delegate.ensureKey(keyAlias, preferStrongBox)
            return result.tier ?: throw IllegalStateException(
                result.errorMessage ?: "Secure Enclave key provisioning failed."
            )
        }

        override suspend fun promptAndEncrypt(
            keyAlias: String,
            tier: HardwareSecurityTier,
            plaintext: ByteArray,
            promptInfo: BiometricPromptSpec
        ): BiometricResult<Pair<ByteArray, ByteArray>> {
            val plaintextData = toMutableNsData(plaintext)
            return suspendCancellableCoroutine { cont ->
                delegate.promptAndEncrypt(
                    keyAlias = keyAlias,
                    tier = tier,
                    plaintext = plaintextData,
                    title = promptInfo.title,
                    subtitle = promptInfo.subtitle,
                    negativeButtonText = promptInfo.negativeButtonText
                ) { result ->
                    try {
                        val mapped: BiometricResult<Pair<ByteArray, ByteArray>> = when (result.status) {
                            SwiftBiometricStatus.SUCCESS -> {
                                val ivData = result.iv
                                val ctData = result.data
                                if (ivData == null || ctData == null) {
                                    BiometricResult.Error(-1, "Secure Enclave returned empty ciphertext.")
                                } else {
                                    BiometricResult.Success(copyToByteArray(ivData) to copyToByteArray(ctData))
                                }
                            }
                            SwiftBiometricStatus.CANCELLED -> BiometricResult.Cancelled
                            SwiftBiometricStatus.KEY_PERMANENTLY_INVALIDATED -> BiometricResult.KeyPermanentlyInvalidated
                            SwiftBiometricStatus.HARDWARE_UNAVAILABLE ->
                                BiometricResult.HardwareUnavailable(result.message ?: "Biometrics unavailable.")
                            SwiftBiometricStatus.LOCKOUT_TEMPORARY -> BiometricResult.Lockout(permanent = false)
                            SwiftBiometricStatus.LOCKOUT_PERMANENT -> BiometricResult.Lockout(permanent = true)
                            SwiftBiometricStatus.ERROR ->
                                BiometricResult.Error(result.errorCode, result.message ?: "Secure Enclave error.")
                        }
                        if (cont.isActive) {
                            cont.resume(mapped)
                        } else if (mapped is BiometricResult.Success) {
                            mapped.value.first.fill(0)
                            mapped.value.second.fill(0)
                        }
                    } finally {
                        wipeMutableNsData(plaintextData)
                        wipeMutableNsData(result.iv)
                        wipeMutableNsData(result.data)
                    }
                }
            }
        }

        override suspend fun promptAndDecrypt(
            keyAlias: String,
            iv: ByteArray,
            ciphertextWithTag: ByteArray,
            promptInfo: BiometricPromptSpec
        ): BiometricResult<ByteArray> {
            val ivData = toNsData(iv)
            val ctData = toNsData(ciphertextWithTag)
            return suspendCancellableCoroutine { cont ->
                delegate.promptAndDecrypt(
                    keyAlias = keyAlias,
                    iv = ivData,
                    ciphertextWithTag = ctData,
                    title = promptInfo.title,
                    subtitle = promptInfo.subtitle,
                    negativeButtonText = promptInfo.negativeButtonText
                ) { result ->
                    try {
                        val mapped: BiometricResult<ByteArray> = when (result.status) {
                            SwiftBiometricStatus.SUCCESS -> {
                                val outData = result.data
                                if (outData == null) {
                                    BiometricResult.Error(-1, "Secure Enclave returned empty plaintext.")
                                } else {
                                    BiometricResult.Success(copyToByteArray(outData))
                                }
                            }
                            SwiftBiometricStatus.CANCELLED -> BiometricResult.Cancelled
                            SwiftBiometricStatus.KEY_PERMANENTLY_INVALIDATED -> BiometricResult.KeyPermanentlyInvalidated
                            SwiftBiometricStatus.HARDWARE_UNAVAILABLE ->
                                BiometricResult.HardwareUnavailable(result.message ?: "Biometrics unavailable.")
                            SwiftBiometricStatus.LOCKOUT_TEMPORARY -> BiometricResult.Lockout(permanent = false)
                            SwiftBiometricStatus.LOCKOUT_PERMANENT -> BiometricResult.Lockout(permanent = true)
                            SwiftBiometricStatus.ERROR ->
                                BiometricResult.Error(result.errorCode, result.message ?: "Secure Enclave error.")
                        }
                        if (cont.isActive) {
                            cont.resume(mapped)
                        } else if (mapped is BiometricResult.Success) {
                            mapped.value.fill(0)
                        }
                    } finally {
                        wipeMutableNsData(result.iv)
                        wipeMutableNsData(result.data)
                    }
                }
            }
        }

        override fun deleteKey(keyAlias: String) {
            delegate.deleteKey(keyAlias)
        }
    }

    private class DocumentBridgeAdapter(
        private val delegate: SwiftDocumentDelegate
    ) : VaultDocumentBridge {
        override suspend fun exportEncryptedVault(
            suggestedFileName: String,
            payload: ByteArray
        ): DocumentExportResult {
            val payloadData = toNsData(payload)
            return suspendCancellableCoroutine { cont ->
                delegate.exportEncryptedVault(suggestedFileName, payloadData) { result ->
                    val mapped = mapExportResult(result, suggestedFileName)
                    if (cont.isActive) cont.resume(mapped)
                }
            }
        }

        override suspend fun importEncryptedVault(maxBytes: Int): DocumentImportResult {
            return suspendCancellableCoroutine { cont ->
                delegate.importEncryptedVault(maxBytes) { result ->
                    try {
                        val mapped = when (result.status) {
                            SwiftDocumentStatus.SUCCESS -> {
                                val data = result.data
                                if (data == null) {
                                    DocumentImportResult.Error("Imported vault payload was empty.")
                                } else {
                                    DocumentImportResult.Success(
                                        displayName = result.displayName ?: "imported.kdbx",
                                        bytes = copyToByteArray(data)
                                    )
                                }
                            }
                            SwiftDocumentStatus.CANCELLED -> DocumentImportResult.Cancelled
                            SwiftDocumentStatus.FILE_TOO_LARGE ->
                                DocumentImportResult.FileTooLarge(if (result.maxBytes > 0) result.maxBytes else maxBytes)
                            SwiftDocumentStatus.ERROR ->
                                DocumentImportResult.Error(result.message ?: "Failed to import vault file.")
                        }
                        if (cont.isActive) {
                            cont.resume(mapped)
                        } else if (mapped is DocumentImportResult.Success) {
                            mapped.bytes.fill(0)
                        }
                    } finally {
                        wipeMutableNsData(result.data)
                    }
                }
            }
        }

        override suspend fun importKeyFile(maxBytes: Int): KeyFileImportResult {
            return suspendCancellableCoroutine { cont ->
                delegate.importKeyFile(maxBytes) { result ->
                    try {
                        val mapped = when (result.status) {
                            SwiftDocumentStatus.SUCCESS -> {
                                val data = result.data
                                if (data == null) {
                                    KeyFileImportResult.Error("Imported key file was empty.")
                                } else {
                                    val bytes = copyToByteArray(data)
                                    KeyFileImportResult.Success(
                                        displayName = result.displayName ?: "keyfile",
                                        keyFileBytes = SecretBytes.adopt(bytes)
                                    )
                                }
                            }
                            SwiftDocumentStatus.CANCELLED -> KeyFileImportResult.Cancelled
                            SwiftDocumentStatus.FILE_TOO_LARGE ->
                                KeyFileImportResult.FileTooLarge(if (result.maxBytes > 0) result.maxBytes else maxBytes)
                            SwiftDocumentStatus.ERROR ->
                                KeyFileImportResult.Error(result.message ?: "Failed to read key file.")
                        }
                        if (cont.isActive) {
                            cont.resume(mapped)
                        } else if (mapped is KeyFileImportResult.Success) {
                            mapped.keyFileBytes.close()
                        }
                    } finally {
                        wipeMutableNsData(result.data)
                    }
                }
            }
        }

        override suspend fun importAttachment(maxBytes: Int): AttachmentImportResult {
            return suspendCancellableCoroutine { cont ->
                delegate.importAttachment(maxBytes) { result ->
                    try {
                        val mapped = when (result.status) {
                            SwiftDocumentStatus.SUCCESS -> {
                                val data = result.data
                                if (data == null || data.length.toInt() == 0) {
                                    AttachmentImportResult.Error("Imported attachment file was empty.")
                                } else {
                                    val bytes = copyToByteArray(data)
                                    AttachmentImportResult.Success(
                                        displayName = result.displayName ?: "attachment.bin",
                                        bytes = SecretBytes.adopt(bytes)
                                    )
                                }
                            }
                            SwiftDocumentStatus.CANCELLED -> AttachmentImportResult.Cancelled
                            SwiftDocumentStatus.FILE_TOO_LARGE ->
                                AttachmentImportResult.FileTooLarge(if (result.maxBytes > 0) result.maxBytes else maxBytes)
                            SwiftDocumentStatus.ERROR ->
                                AttachmentImportResult.Error(result.message ?: "Failed to read attachment file.")
                        }
                        if (cont.isActive) {
                            cont.resume(mapped)
                        } else if (mapped is AttachmentImportResult.Success) {
                            mapped.bytes.close()
                        }
                    } finally {
                        wipeMutableNsData(result.data)
                    }
                }
            }
        }

        override suspend fun exportAttachment(
            suggestedFileName: String,
            payload: SecretBytes
        ): DocumentExportResult {
            val cleanName = suggestedFileName.trim().ifEmpty { "attachment.bin" }
            val payloadData = payload.useBytes { toMutableNsData(it) }
            return suspendCancellableCoroutine { cont ->
                delegate.exportAttachment(cleanName, payloadData) { result ->
                    try {
                        val mapped = mapExportResult(result, cleanName)
                        if (cont.isActive) cont.resume(mapped)
                    } finally {
                        wipeMutableNsData(payloadData)
                        wipeMutableNsData(result.data)
                    }
                }
            }
        }
    }

    private class EmergencyPdfAdapter(
        private val delegate: SwiftEmergencyPdfDelegate
    ) : EmergencyKitPdfExporter {
        override suspend fun exportPdf(
            data: EmergencyKitData,
            suggestedFileName: String
        ): DocumentExportResult {
            val secretKeyBytes = data.secretKeyFormatted?.toUtf8SecretBytes()
            val secretKeyNs = secretKeyBytes?.useBytes { toMutableNsData(it) }
            secretKeyBytes?.close()
            return suspendCancellableCoroutine { cont ->
                delegate.exportPdf(
                    vaultName = data.vaultName,
                    generatedDateIso = data.generatedDateIso,
                    kdfSummary = data.kdfSummary,
                    secretKeyFormattedUtf8 = secretKeyNs,
                    backupLocationHint = data.backupLocationHint,
                    suggestedFileName = suggestedFileName
                ) { result ->
                    try {
                        val mapped = mapExportResult(result, suggestedFileName)
                        if (cont.isActive) cont.resume(mapped)
                    } finally {
                        wipeMutableNsData(secretKeyNs)
                        wipeMutableNsData(result.data)
                    }
                }
            }
        }
    }
}

private fun mapExportResult(
    result: SwiftDocumentOpResult,
    fallbackName: String
): DocumentExportResult = when (result.status) {
    SwiftDocumentStatus.SUCCESS -> DocumentExportResult.Success(
        displayName = result.displayName ?: fallbackName,
        bytesWritten = result.bytesWritten
    )
    SwiftDocumentStatus.CANCELLED -> DocumentExportResult.Cancelled
    SwiftDocumentStatus.FILE_TOO_LARGE,
    SwiftDocumentStatus.ERROR -> DocumentExportResult.Error(result.message ?: "Export failed.")
}

private fun toNsData(bytes: ByteArray): NSData =
    if (bytes.isEmpty()) {
        NSData()
    } else {
        bytes.usePinned { pinned ->
            NSData.create(bytes = pinned.addressOf(0), length = bytes.size.toULong())
        }
    }

private fun toMutableNsData(bytes: ByteArray): NSMutableData {
    val out = NSMutableData()
    if (bytes.isNotEmpty()) {
        bytes.usePinned { pinned ->
            out.appendBytes(bytes = pinned.addressOf(0), length = bytes.size.toULong())
        }
    }
    return out
}

private fun copyToByteArray(data: NSData): ByteArray {
    val len = data.length.toInt()
    if (len == 0) return ByteArray(0)
    val ptr = data.bytes ?: return ByteArray(0)
    val out = ByteArray(len)
    out.usePinned { pinned ->
        memcpy(pinned.addressOf(0), ptr, data.length)
    }
    return out
}

private fun wipeMutableNsData(data: NSMutableData?) {
    if (data == null) return
    val len = data.length
    val ptr = data.mutableBytes
    if (ptr != null && len > 0uL) {
        memset(ptr, 0, len)
    }
}
