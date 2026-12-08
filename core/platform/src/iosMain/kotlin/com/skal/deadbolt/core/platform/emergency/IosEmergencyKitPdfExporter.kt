package com.skal.deadbolt.core.platform.emergency

import com.skal.deadbolt.core.platform.IosPlatformBridge
import com.skal.deadbolt.core.platform.security.AutoLockController
import com.skal.deadbolt.core.platform.storage.DocumentExportResult

class IosEmergencyKitPdfExporter(
    private val autoLockController: AutoLockController? = null
) : EmergencyKitPdfExporter {

    override suspend fun exportPdf(
        data: EmergencyKitData,
        suggestedFileName: String
    ): DocumentExportResult {
        val delegate = IosPlatformBridge.emergencyKitPdfExporter
            ?: return DocumentExportResult.Error("iOS Emergency Kit PDF exporter bridge is not registered.")
        return if (autoLockController != null) {
            autoLockController.withSystemDialogExemption {
                delegate.exportPdf(data, suggestedFileName)
            }
        } else {
            delegate.exportPdf(data, suggestedFileName)
        }
    }
}
