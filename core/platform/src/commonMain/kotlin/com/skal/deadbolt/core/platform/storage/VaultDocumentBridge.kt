package com.skal.deadbolt.core.platform.storage

import com.skal.deadbolt.core.crypto.memory.SecretBytes

sealed interface DocumentExportResult {
    data class Success(val displayName: String, val bytesWritten: Long) : DocumentExportResult
    data object Cancelled : DocumentExportResult
    data class Error(val message: String) : DocumentExportResult
}

sealed interface DocumentImportResult {
    class Success(val displayName: String, val bytes: ByteArray) : DocumentImportResult {
        override fun toString(): String = "DocumentImportResult.Success(displayName=$displayName, bytes=${bytes.size})"
    }

    data object Cancelled : DocumentImportResult
    data class FileTooLarge(val maxBytes: Int) : DocumentImportResult
    data class Error(val message: String) : DocumentImportResult
}

sealed interface KeyFileImportResult {
    class Success(val displayName: String, val keyFileBytes: SecretBytes) : KeyFileImportResult {
        override fun toString(): String = "KeyFileImportResult.Success(displayName=$displayName, keyFileBytes=REDACTED)"
    }

    data object Cancelled : KeyFileImportResult
    data class FileTooLarge(val maxBytes: Int) : KeyFileImportResult
    data class Error(val message: String) : KeyFileImportResult
}

sealed interface AttachmentImportResult {
    class Success(val displayName: String, val bytes: SecretBytes) : AttachmentImportResult {
        override fun toString(): String =
            "AttachmentImportResult.Success(displayName=$displayName, size=${bytes.size}, bytes=REDACTED)"
    }

    data object Cancelled : AttachmentImportResult
    data class FileTooLarge(val maxBytes: Int) : AttachmentImportResult
    data class Error(val message: String) : AttachmentImportResult
}

/**
 * Zero-permission platform document picker contract (Android SAF / iOS UIDocumentPicker).
 */
interface VaultDocumentBridge {

    suspend fun exportEncryptedVault(
        suggestedFileName: String,
        payload: ByteArray
    ): DocumentExportResult

    suspend fun importEncryptedVault(
        maxBytes: Int = DEFAULT_MAX_VAULT_BYTES
    ): DocumentImportResult

    suspend fun importKeyFile(
        maxBytes: Int = DEFAULT_MAX_KEY_FILE_BYTES
    ): KeyFileImportResult

    suspend fun importAttachment(
        maxBytes: Int = DEFAULT_MAX_ATTACHMENT_BYTES
    ): AttachmentImportResult

    suspend fun exportAttachment(
        suggestedFileName: String,
        payload: SecretBytes
    ): DocumentExportResult

    companion object {
        const val DEFAULT_MAX_VAULT_BYTES: Int = 64 * 1024 * 1024 // 64 MiB
        const val DEFAULT_MAX_KEY_FILE_BYTES: Int = 1 * 1024 * 1024 // 1 MiB
        const val DEFAULT_MAX_ATTACHMENT_BYTES: Int = 10 * 1024 * 1024 // 10 MiB
    }
}
