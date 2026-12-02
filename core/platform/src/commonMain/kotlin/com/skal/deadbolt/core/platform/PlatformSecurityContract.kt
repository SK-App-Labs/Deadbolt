package com.skal.deadbolt.core.platform

import com.skal.deadbolt.core.crypto.CryptoModuleMetadata

/**
 * Step 0 placeholder contract establishing `:core:platform` and verifying its dependency on `:core:crypto`.
 * Keystore StrongBox, Secure Enclave, SAF/DocumentPicker, and sensitive clipboard hooks are implemented in later steps.
 */
object PlatformModuleMetadata {
    const val MODULE_NAME: String = "core:platform"
    const val CRYPTO_DEPENDENCY: String = CryptoModuleMetadata.MODULE_NAME
    const val CLIPBOARD_AUTO_WIPE_SECONDS: Int = 30
}

/**
 * Marker interface for future hardware-backed platform security contracts.
 */
interface PlatformSecurityContract

/**
 * Identifies the hardware security backend bound by `androidMain` / `iosMain`.
 */
expect val platformSecurityBackend: String
