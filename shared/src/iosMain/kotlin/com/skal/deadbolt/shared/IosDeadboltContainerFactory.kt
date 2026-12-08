package com.skal.deadbolt.shared

import com.skal.deadbolt.core.platform.biometrics.IosHardwareBiometricBackend
import com.skal.deadbolt.core.platform.clipboard.IosClipboardBackend
import com.skal.deadbolt.core.platform.emergency.IosEmergencyKitPdfExporter
import com.skal.deadbolt.core.platform.security.AutoLockConfig
import com.skal.deadbolt.core.platform.security.AutoLockController
import com.skal.deadbolt.core.platform.storage.IosDocumentBridge
import com.skal.deadbolt.core.platform.storage.IosPrivateStorage
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob

object IosDeadboltContainerFactory {

    private var cached: DeadboltAppContainer? = null

    fun getOrCreate(): DeadboltAppContainer {
        cached?.let { return it }
        val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
        val autoLockController = AutoLockController(appScope, AutoLockConfig())
        return DeadboltAppContainer.build(
            appScope = appScope,
            privateStorage = IosPrivateStorage(),
            biometricBackend = IosHardwareBiometricBackend(autoLockController),
            clipboardBackend = IosClipboardBackend(),
            documentBridge = IosDocumentBridge(autoLockController),
            emergencyKitPdfExporter = IosEmergencyKitPdfExporter(autoLockController),
            autoLockController = autoLockController
        ).also { cached = it }
    }

    fun onSceneBackgrounded() {
        cached?.autoLockController?.onAppBackgrounded()
    }

    fun onSceneForegrounded() {
        cached?.autoLockController?.onAppForegrounded()
    }

    fun onProtectedDataUnavailable() {
        cached?.autoLockController?.onScreenOff()
    }

    fun onUserInteraction() {
        cached?.autoLockController?.onUserInteraction()
    }

    fun isVaultUnlocked(): Boolean = cached?.autoLockController?.isVaultUnlocked ?: false

    fun isSystemDialogExempt(): Boolean = cached?.autoLockController?.isSystemDialogExempt ?: false
}
