package com.skal.deadbolt.core.platform.storage

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.platform.IosPlatformBridge
import com.skal.deadbolt.core.platform.security.AutoLockController

class IosDocumentBridge(
    private val autoLockController: AutoLockController? = null
) : VaultDocumentBridge {

    override suspend fun exportEncryptedVault(
        suggestedFileName: String,
        payload: ByteArray
    ): DocumentExportResult {
        val delegate = IosPlatformBridge.documentBridge
            ?: return DocumentExportResult.Error("iOS Document Picker bridge is not registered.")
        return if (autoLockController != null) {
            autoLockController.withSystemDialogExemption {
                delegate.exportEncryptedVault(suggestedFileName, payload)
            }
        } else {
            delegate.exportEncryptedVault(suggestedFileName, payload)
        }
    }

    override suspend fun importEncryptedVault(maxBytes: Int): DocumentImportResult {
        require(maxBytes > 0) { "maxBytes must be positive." }
        val delegate = IosPlatformBridge.documentBridge
            ?: return DocumentImportResult.Error("iOS Document Picker bridge is not registered.")
        return if (autoLockController != null) {
            autoLockController.withSystemDialogExemption {
                delegate.importEncryptedVault(maxBytes)
            }
        } else {
            delegate.importEncryptedVault(maxBytes)
        }
    }

    override suspend fun importKeyFile(maxBytes: Int): KeyFileImportResult {
        require(maxBytes > 0) { "maxBytes must be positive." }
        val delegate = IosPlatformBridge.documentBridge
            ?: return KeyFileImportResult.Error("iOS Document Picker bridge is not registered.")
        return if (autoLockController != null) {
            autoLockController.withSystemDialogExemption {
                delegate.importKeyFile(maxBytes)
            }
        } else {
            delegate.importKeyFile(maxBytes)
        }
    }

    override suspend fun importAttachment(maxBytes: Int): AttachmentImportResult {
        require(maxBytes > 0) { "maxBytes must be positive." }
        val delegate = IosPlatformBridge.documentBridge
            ?: return AttachmentImportResult.Error("iOS Document Picker bridge is not registered.")
        return if (autoLockController != null) {
            autoLockController.withSystemDialogExemption {
                delegate.importAttachment(maxBytes)
            }
        } else {
            delegate.importAttachment(maxBytes)
        }
    }

    override suspend fun exportAttachment(
        suggestedFileName: String,
        payload: SecretBytes
    ): DocumentExportResult {
        require(!payload.isDestroyed) { "Attachment payload has already been wiped." }
        val delegate = IosPlatformBridge.documentBridge
            ?: return DocumentExportResult.Error("iOS Document Picker bridge is not registered.")
        return if (autoLockController != null) {
            autoLockController.withSystemDialogExemption {
                delegate.exportAttachment(suggestedFileName, payload)
            }
        } else {
            delegate.exportAttachment(suggestedFileName, payload)
        }
    }
}
