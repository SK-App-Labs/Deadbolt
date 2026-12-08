package com.skal.deadbolt.core.platform.storage

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.ZeroizingByteArrayOutputStream
import com.skal.deadbolt.core.platform.AndroidActivityHost
import com.skal.deadbolt.core.platform.security.AutoLockController
import java.io.InputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Zero-permission Android Storage Access Framework (SAF) document bridge.
 * Supports local storage, USB drives, Google Drive, and any third-party DocumentsProvider
 * without requesting `INTERNET` or broad storage permissions.
 */
class AndroidDocumentBridge(
    private val appContext: Context,
    private val activityHost: AndroidActivityHost,
    private val autoLockController: AutoLockController? = null
) : VaultDocumentBridge {

    override suspend fun exportEncryptedVault(
        suggestedFileName: String,
        payload: ByteArray
    ): DocumentExportResult {
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "application/octet-stream"
            putExtra(Intent.EXTRA_TITLE, suggestedFileName)
        }

        val result = launchWithExemption(intent)
            ?: return DocumentExportResult.Error("No active Activity available to launch SAF picker.")
        if (result.resultCode != Activity.RESULT_OK) return DocumentExportResult.Cancelled
        val uri = result.data?.data ?: return DocumentExportResult.Cancelled

        return withContext(Dispatchers.IO) {
            try {
                appContext.contentResolver.openOutputStream(uri, "wt")?.use { out ->
                    out.write(payload)
                    out.flush()
                } ?: return@withContext DocumentExportResult.Error("Unable to open SAF output stream.")

                val name = resolveDisplayName(uri) ?: suggestedFileName
                DocumentExportResult.Success(displayName = name, bytesWritten = payload.size.toLong())
            } catch (e: Throwable) {
                DocumentExportResult.Error(e.message ?: "Failed to export encrypted vault.")
            }
        }
    }

    override suspend fun importEncryptedVault(maxBytes: Int): DocumentImportResult {
        require(maxBytes > 0) { "maxBytes must be positive." }
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            putExtra(Intent.EXTRA_MIME_TYPES, arrayOf("application/octet-stream", "*/*"))
        }

        val result = launchWithExemption(intent)
            ?: return DocumentImportResult.Error("No active Activity available to launch SAF picker.")
        if (result.resultCode != Activity.RESULT_OK) return DocumentImportResult.Cancelled
        val uri = result.data?.data ?: return DocumentImportResult.Cancelled

        return withContext(Dispatchers.IO) {
            try {
                val inputStream = appContext.contentResolver.openInputStream(uri)
                    ?: return@withContext DocumentImportResult.Error("Unable to open SAF input stream.")
                val bytes = inputStream.use { readBoundedBytes(it, maxBytes) }
                    ?: return@withContext DocumentImportResult.FileTooLarge(maxBytes)

                val name = resolveDisplayName(uri) ?: "imported.kdbx"
                DocumentImportResult.Success(displayName = name, bytes = bytes)
            } catch (e: Throwable) {
                DocumentImportResult.Error(e.message ?: "Failed to import vault file.")
            }
        }
    }

    override suspend fun importKeyFile(maxBytes: Int): KeyFileImportResult {
        require(maxBytes > 0) { "maxBytes must be positive." }
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        }

        val result = launchWithExemption(intent)
            ?: return KeyFileImportResult.Error("No active Activity available to launch SAF picker.")
        if (result.resultCode != Activity.RESULT_OK) return KeyFileImportResult.Cancelled
        val uri = result.data?.data ?: return KeyFileImportResult.Cancelled

        return withContext(Dispatchers.IO) {
            try {
                val inputStream = appContext.contentResolver.openInputStream(uri)
                    ?: return@withContext KeyFileImportResult.Error("Unable to open key file stream.")
                val bytes = inputStream.use { readBoundedBytes(it, maxBytes) }
                    ?: return@withContext KeyFileImportResult.FileTooLarge(maxBytes)

                val name = resolveDisplayName(uri) ?: "keyfile"
                KeyFileImportResult.Success(displayName = name, keyFileBytes = SecretBytes.adopt(bytes))
            } catch (e: Throwable) {
                KeyFileImportResult.Error(e.message ?: "Failed to read key file.")
            }
        }
    }

    override suspend fun importAttachment(maxBytes: Int): AttachmentImportResult {
        require(maxBytes > 0) { "maxBytes must be positive." }
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        }

        val result = launchWithExemption(intent)
            ?: return AttachmentImportResult.Error("No active Activity available to launch SAF picker.")
        if (result.resultCode != Activity.RESULT_OK) return AttachmentImportResult.Cancelled
        val uri = result.data?.data ?: return AttachmentImportResult.Cancelled

        return withContext(Dispatchers.IO) {
            try {
                val inputStream = appContext.contentResolver.openInputStream(uri)
                    ?: return@withContext AttachmentImportResult.Error("Unable to open attachment stream.")
                val bytes = inputStream.use { readBoundedBytes(it, maxBytes) }
                    ?: return@withContext AttachmentImportResult.FileTooLarge(maxBytes)
                if (bytes.isEmpty()) {
                    return@withContext AttachmentImportResult.Error("Selected attachment file is empty.")
                }

                val name = resolveDisplayName(uri) ?: "attachment.bin"
                AttachmentImportResult.Success(displayName = name, bytes = SecretBytes.adopt(bytes))
            } catch (e: Throwable) {
                AttachmentImportResult.Error(e.message ?: "Failed to read attachment file.")
            }
        }
    }

    override suspend fun exportAttachment(
        suggestedFileName: String,
        payload: SecretBytes
    ): DocumentExportResult {
        require(!payload.isDestroyed) { "Attachment payload has already been wiped." }
        val cleanName = suggestedFileName.trim().ifEmpty { "attachment.bin" }
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "application/octet-stream"
            putExtra(Intent.EXTRA_TITLE, cleanName)
        }

        val result = launchWithExemption(intent)
            ?: return DocumentExportResult.Error("No active Activity available to launch SAF picker.")
        if (result.resultCode != Activity.RESULT_OK) return DocumentExportResult.Cancelled
        val uri = result.data?.data ?: return DocumentExportResult.Cancelled

        return withContext(Dispatchers.IO) {
            try {
                val written = appContext.contentResolver.openOutputStream(uri, "wt")?.use { out ->
                    payload.useBytes { bytes ->
                        out.write(bytes)
                        out.flush()
                        bytes.size.toLong()
                    }
                } ?: return@withContext DocumentExportResult.Error("Unable to open SAF output stream.")

                val name = resolveDisplayName(uri) ?: cleanName
                DocumentExportResult.Success(displayName = name, bytesWritten = written)
            } catch (e: Throwable) {
                DocumentExportResult.Error(e.message ?: "Failed to export attachment.")
            }
        }
    }

    internal suspend fun launchCreateDocumentWithExemption(
        mimeType: String,
        suggestedFileName: String
    ): Uri? {
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = mimeType
            putExtra(Intent.EXTRA_TITLE, suggestedFileName)
        }
        val result = launchWithExemption(intent) ?: return null
        if (result.resultCode != Activity.RESULT_OK) return null
        return result.data?.data
    }

    internal fun resolveDisplayName(uri: Uri): String? {
        return try {
            appContext.contentResolver.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME),
                null,
                null,
                null
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) cursor.getString(idx) else null
                } else {
                    null
                }
            }
        } catch (_: Throwable) {
            null
        }
    }

    private suspend fun launchWithExemption(intent: Intent) =
        if (autoLockController != null) {
            autoLockController.withSystemDialogExemption {
                activityHost.launchActivityForResult(intent)
            }
        } else {
            activityHost.launchActivityForResult(intent)
        }

    private fun readBoundedBytes(input: InputStream, maxBytes: Int): ByteArray? {
        val buffer = ByteArray(8_192)
        var total = 0L
        try {
            ZeroizingByteArrayOutputStream(minOf(maxBytes, 8_192)).use { out ->
                while (true) {
                    val read = input.read(buffer)
                    if (read == -1) break
                    total += read.toLong()
                    if (total > maxBytes.toLong()) {
                        return null
                    }
                    out.write(buffer, 0, read)
                }
                return out.toByteArray()
            }
        } finally {
            buffer.fill(0)
        }
    }
}
