package com.skal.deadbolt.shared

import kotlin.concurrent.Volatile

class SwiftQuickTypeIdentity(
    val entryUuidHex: String,
    val domain: String,
    val username: String
)

interface SwiftQuickTypeDelegate {
    fun isAutoFillEnabled(): Boolean
    fun refreshAutoFillEnabled(completion: (Boolean) -> Unit)
    fun openAutoFillSettings(completion: (Boolean) -> Unit)
    fun syncIdentities(identities: List<SwiftQuickTypeIdentity>, completion: (Boolean) -> Unit)
    fun clearIdentities(completion: (Boolean) -> Unit)
}

/**
 * Registers the Swift `ASCredentialIdentityStore` & `ASSettingsHelper` adapter for iOS AutoFill QuickType.
 */
object DeadboltQuickTypeBridgeRegistry {
    @Volatile
    var delegate: SwiftQuickTypeDelegate? = null
        private set

    fun register(delegate: SwiftQuickTypeDelegate) {
        this.delegate = delegate
        delegate.refreshAutoFillEnabled { _ -> }
    }
}
