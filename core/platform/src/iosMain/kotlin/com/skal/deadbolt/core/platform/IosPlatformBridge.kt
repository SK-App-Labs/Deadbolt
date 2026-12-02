package com.skal.deadbolt.core.platform

import com.skal.deadbolt.core.platform.biometrics.HardwareBiometricBackend
import com.skal.deadbolt.core.platform.emergency.EmergencyKitPdfExporter
import com.skal.deadbolt.core.platform.storage.VaultDocumentBridge
import kotlin.concurrent.Volatile

/**
 * Fail-closed Swift bridge registry for Apple frameworks (`LocalAuthentication` / Secure Enclave,
 * `UIDocumentPickerViewController`, `UIGraphicsPDFRenderer`), matching Step 1's `IosCryptoBridge`.
 *
 * Backup-excluded private storage (`IosPrivateStorage`) and `UIPasteboard` (`IosClipboardBackend`)
 * are implemented natively in Kotlin/Native without requiring this bridge.
 */
object IosPlatformBridge {

    @Volatile
    var biometricBackend: HardwareBiometricBackend? = null

    @Volatile
    var documentBridge: VaultDocumentBridge? = null

    @Volatile
    var emergencyKitPdfExporter: EmergencyKitPdfExporter? = null
}
