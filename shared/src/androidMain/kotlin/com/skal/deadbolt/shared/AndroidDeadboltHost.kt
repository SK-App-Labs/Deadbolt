package com.skal.deadbolt.shared

import android.app.Activity
import android.content.Context
import androidx.fragment.app.FragmentActivity
import com.skal.deadbolt.core.platform.AndroidActivityHost
import com.skal.deadbolt.core.platform.biometrics.AndroidHardwareBiometricBackend
import com.skal.deadbolt.core.platform.clipboard.AndroidClipboardBackend
import com.skal.deadbolt.core.platform.emergency.AndroidEmergencyKitPdfExporter
import com.skal.deadbolt.core.platform.security.AndroidAutoLockObserver
import com.skal.deadbolt.core.platform.security.AutoLockConfig
import com.skal.deadbolt.core.platform.security.AutoLockController
import com.skal.deadbolt.core.platform.security.applyFlagSecure
import com.skal.deadbolt.core.platform.storage.AndroidDocumentBridge
import com.skal.deadbolt.core.platform.storage.AndroidPrivateStorage
import com.skal.deadbolt.shared.autofill.AndroidAutofillSettingsHolder
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob

/**
 * Process-retained Android runtime holder so configuration changes (screen rotation, dark mode
 * toggle, foldable posture changes) NEVER lock or destroy an active unlocked vault, while
 * `ProcessLifecycleOwner` `ON_STOP` and `ACTION_SCREEN_OFF` lock and wipe RAM immediately.
 */
class AndroidDeadboltHost private constructor(appContext: Context) {

    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val activityHost = AndroidActivityHost()
    private val autoLockController = AutoLockController(appScope, AutoLockConfig())
    private val autoLockObserver = AndroidAutoLockObserver(appContext, autoLockController)

    val container: DeadboltAppContainer

    init {
        AndroidAutofillSettingsHolder.init(appContext, activityHost)
        val privateStorage = AndroidPrivateStorage(appContext)
        val biometricBackend = AndroidHardwareBiometricBackend(
            appContext = appContext,
            activityHost = activityHost,
            autoLockController = autoLockController
        )
        val documentBridge = AndroidDocumentBridge(
            appContext = appContext,
            activityHost = activityHost,
            autoLockController = autoLockController
        )
        val pdfExporter = AndroidEmergencyKitPdfExporter(appContext, documentBridge)
        val clipboardBackend = AndroidClipboardBackend(appContext)

        container = DeadboltAppContainer.build(
            appScope = appScope,
            privateStorage = privateStorage,
            biometricBackend = biometricBackend,
            clipboardBackend = clipboardBackend,
            documentBridge = documentBridge,
            emergencyKitPdfExporter = pdfExporter,
            autoLockController = autoLockController
        )

        autoLockObserver.start()
    }

    /**
     * Must be invoked in `Activity.onCreate()` BEFORE `STARTED` so SAF `ActivityResultLauncher`
     * (when [registerSafLauncher] is true) and `BiometricPrompt` host bindings register safely.
     */
    fun attachActivity(activity: FragmentActivity, registerSafLauncher: Boolean = true) {
        activity.applyFlagSecure()
        activityHost.attach(activity, registerSafLauncher = registerSafLauncher)
    }

    fun detachActivity(activity: FragmentActivity) {
        activityHost.detach(activity)
    }

    fun onUserInteraction() {
        autoLockController.onUserInteraction()
    }

    fun applyFlagSecure(activity: Activity) {
        activity.applyFlagSecure()
    }

    companion object {
        @Volatile
        private var instance: AndroidDeadboltHost? = null

        fun getOrCreate(context: Context): AndroidDeadboltHost =
            instance ?: synchronized(this) {
                instance ?: AndroidDeadboltHost(context.applicationContext).also { instance = it }
            }
    }
}
