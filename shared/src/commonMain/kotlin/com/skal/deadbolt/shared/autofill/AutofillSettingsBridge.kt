package com.skal.deadbolt.shared.autofill

import com.skal.deadbolt.core.platform.security.AutoLockController

enum class AutofillPlatform {
    ANDROID,
    IOS
}

data class AutofillServiceStatus(
    val supported: Boolean,
    val enabled: Boolean,
    val platform: AutofillPlatform = AutofillPlatform.ANDROID,
    val supportsQuickTypeSync: Boolean = false
)

/**
 * Strictly non-secret domain + username identity metadata for iOS QuickType (`ASCredentialIdentityStore`).
 * NEVER contains passwords, notes, or TOTP seeds.
 */
data class QuickTypeIdentity(
    val entryUuidHex: String,
    val domain: String,
    val username: String
)

expect fun queryAutofillServiceStatus(): AutofillServiceStatus

expect suspend fun openAutofillServiceSettings(autoLockController: AutoLockController): Boolean

expect suspend fun syncQuickTypeIdentities(identities: List<QuickTypeIdentity>): Boolean

expect suspend fun clearQuickTypeIdentities(): Boolean
