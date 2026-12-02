package com.skal.deadbolt.core.platform.storage

import com.skal.deadbolt.core.platform.IosPlatformBridge

class IosDocumentBridge : VaultDocumentBridge {

    override suspend fun exportEncryptedVault(
        suggestedFileName: String,
        payload: ByteArray
    ): DocumentExportResult =
        IosPlatformBridge.documentBridge?.exportEncryptedVault(suggestedFileName, payload)
            ?: DocumentExportResult.Error("iOS Document Picker bridge is not registered.")

    override suspend fun importEncryptedVault(maxBytes: Int): DocumentImportResult =
        IosPlatformBridge.documentBridge?.importEncryptedVault(maxBytes)
            ?: DocumentImportResult.Error("iOS Document Picker bridge is not registered.")

    override suspend fun importKeyFile(maxBytes: Int): KeyFileImportResult =
        IosPlatformBridge.documentBridge?.importKeyFile(maxBytes)
            ?: KeyFileImportResult.Error("iOS Document Picker bridge is not registered.")
}
