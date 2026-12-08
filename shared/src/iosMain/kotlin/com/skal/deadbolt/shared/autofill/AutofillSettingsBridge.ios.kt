package com.skal.deadbolt.shared.autofill

import com.skal.deadbolt.core.platform.security.AutoLockController
import com.skal.deadbolt.shared.DeadboltQuickTypeBridgeRegistry
import com.skal.deadbolt.shared.SwiftQuickTypeIdentity
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume

actual fun queryAutofillServiceStatus(): AutofillServiceStatus {
    val delegate = DeadboltQuickTypeBridgeRegistry.delegate
    delegate?.refreshAutoFillEnabled { _ -> }
    return AutofillServiceStatus(
        supported = true,
        enabled = delegate?.isAutoFillEnabled() ?: false,
        platform = AutofillPlatform.IOS,
        supportsQuickTypeSync = delegate != null
    )
}

actual suspend fun openAutofillServiceSettings(autoLockController: AutoLockController): Boolean {
    val delegate = DeadboltQuickTypeBridgeRegistry.delegate ?: return false
    return autoLockController.withSystemDialogExemption {
        suspendCancellableCoroutine { cont ->
            delegate.openAutoFillSettings { opened ->
                if (cont.isActive) cont.resume(opened)
            }
        }
    }
}

actual suspend fun syncQuickTypeIdentities(identities: List<QuickTypeIdentity>): Boolean {
    val delegate = DeadboltQuickTypeBridgeRegistry.delegate ?: return false
    val swiftList = identities.map {
        SwiftQuickTypeIdentity(
            entryUuidHex = it.entryUuidHex,
            domain = it.domain,
            username = it.username
        )
    }
    return suspendCancellableCoroutine { cont ->
        delegate.syncIdentities(swiftList) { ok ->
            if (cont.isActive) cont.resume(ok)
        }
    }
}

actual suspend fun clearQuickTypeIdentities(): Boolean {
    val delegate = DeadboltQuickTypeBridgeRegistry.delegate ?: return false
    return suspendCancellableCoroutine { cont ->
        delegate.clearIdentities { ok ->
            if (cont.isActive) cont.resume(ok)
        }
    }
}
