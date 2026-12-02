package com.skal.deadbolt.shared

import com.skal.deadbolt.core.platform.biometrics.IosHardwareBiometricBackend
import com.skal.deadbolt.core.platform.clipboard.IosClipboardBackend
import com.skal.deadbolt.core.platform.emergency.IosEmergencyKitPdfExporter
import com.skal.deadbolt.core.platform.storage.IosDocumentBridge
import com.skal.deadbolt.core.platform.storage.IosPrivateStorage
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob

object IosDeadboltContainerFactory {

    private var cached: DeadboltAppContainer? = null

    fun getOrCreate(): DeadboltAppContainer =
        cached ?: DeadboltAppContainer.build(
            appScope = CoroutineScope(SupervisorJob() + Dispatchers.Main),
            privateStorage = IosPrivateStorage(),
            biometricBackend = IosHardwareBiometricBackend(),
            clipboardBackend = IosClipboardBackend(),
            documentBridge = IosDocumentBridge(),
            emergencyKitPdfExporter = IosEmergencyKitPdfExporter()
        ).also { cached = it }

    fun onSceneBackgrounded() {
        cached?.autoLockController?.onAppBackgrounded()
    }

    fun onSceneForegrounded() {
        cached?.autoLockController?.onAppForegrounded()
    }

    fun onUserInteraction() {
        cached?.autoLockController?.onUserInteraction()
    }
}
