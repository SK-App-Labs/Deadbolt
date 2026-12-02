package com.skal.deadbolt.core.platform.emergency

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.platform.storage.DocumentExportResult

/**
 * Printable single-page Emergency Kit payload.
 *
 * Security invariant: NEVER accepts or prints the user's Master Password; the PDF renders clean
 * blank hand-writable boxes so the user records the Master Password offline with a pen.
 */
class EmergencyKitData(
    val vaultName: String,
    val generatedDateIso: String,
    val kdfSummary: String,
    val secretKeyFormatted: SecretChars? = null,
    val backupLocationHint: String = "Local Storage / USB / Cloud Drive"
) : AutoCloseable {

    init {
        require(vaultName.isNotBlank()) { "EmergencyKitData vaultName must not be blank." }
        require(generatedDateIso.isNotBlank()) { "EmergencyKitData generatedDateIso must not be blank." }
        require(kdfSummary.isNotBlank()) { "EmergencyKitData kdfSummary must not be blank." }
        if (secretKeyFormatted != null) {
            require(!secretKeyFormatted.isDestroyed && secretKeyFormatted.size > 0) {
                "EmergencyKitData secretKeyFormatted must be non-empty when provided."
            }
        }
    }

    override fun close() {
        secretKeyFormatted?.close()
    }

    override fun toString(): String =
        "EmergencyKitData(vaultName=$vaultName, generatedDateIso=$generatedDateIso, " +
            "kdfSummary=$kdfSummary, secretKey=${if (secretKeyFormatted != null) "REDACTED" else "NONE"}, " +
            "backupLocationHint=$backupLocationHint)"
}

/**
 * Generates a printable single-page Emergency Kit PDF streamed directly to the user's chosen
 * destination (SAF on Android / Document Picker on iOS) with zero unencrypted temp files left on disk.
 */
interface EmergencyKitPdfExporter {
    suspend fun exportPdf(
        data: EmergencyKitData,
        suggestedFileName: String
    ): DocumentExportResult
}
