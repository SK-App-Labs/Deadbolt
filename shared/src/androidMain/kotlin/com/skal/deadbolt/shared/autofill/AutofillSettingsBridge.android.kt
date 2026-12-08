package com.skal.deadbolt.shared.autofill

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.view.autofill.AutofillManager
import com.skal.deadbolt.core.platform.AndroidActivityHost
import com.skal.deadbolt.core.platform.security.AutoLockController
import java.lang.ref.WeakReference
import kotlin.concurrent.Volatile

object AndroidAutofillSettingsHolder {
    @Volatile
    internal var appContextRef: WeakReference<Context>? = null

    @Volatile
    internal var activityHostRef: WeakReference<AndroidActivityHost>? = null

    fun init(appContext: Context, activityHost: AndroidActivityHost) {
        appContextRef = WeakReference(appContext.applicationContext)
        activityHostRef = WeakReference(activityHost)
    }
}

actual fun queryAutofillServiceStatus(): AutofillServiceStatus {
    val ctx = AndroidAutofillSettingsHolder.appContextRef?.get()
        ?: return AutofillServiceStatus(supported = false, enabled = false)
    val manager = ctx.getSystemService(AutofillManager::class.java)
        ?: return AutofillServiceStatus(supported = false, enabled = false)
    return AutofillServiceStatus(
        supported = manager.isAutofillSupported,
        enabled = manager.hasEnabledAutofillServices(),
        platform = AutofillPlatform.ANDROID,
        supportsQuickTypeSync = false
    )
}

actual suspend fun openAutofillServiceSettings(autoLockController: AutoLockController): Boolean {
    val ctx = AndroidAutofillSettingsHolder.appContextRef?.get() ?: return false
    val host = AndroidAutofillSettingsHolder.activityHostRef?.get()
    val requestIntent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
        data = Uri.parse("package:${ctx.packageName}")
    }
    val fallbackIntent = Intent(Settings.ACTION_SETTINGS)

    return autoLockController.withSystemDialogExemption {
        if (host?.currentActivity() != null) {
            val res = runCatching { host.launchActivityForResult(requestIntent) }.getOrNull()
            if (res != null) {
                true
            } else {
                runCatching { host.launchActivityForResult(fallbackIntent) != null }.getOrDefault(false)
            }
        } else {
            val startedPrimary = runCatching {
                ctx.startActivity(Intent(requestIntent).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                true
            }.getOrDefault(false)
            if (startedPrimary) {
                true
            } else {
                runCatching {
                    ctx.startActivity(Intent(fallbackIntent).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                    true
                }.getOrDefault(false)
            }
        }
    }
}

actual suspend fun syncQuickTypeIdentities(identities: List<QuickTypeIdentity>): Boolean = false

actual suspend fun clearQuickTypeIdentities(): Boolean = false
