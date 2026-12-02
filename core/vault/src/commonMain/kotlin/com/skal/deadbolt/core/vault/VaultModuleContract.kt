package com.skal.deadbolt.core.vault

import com.skal.deadbolt.core.crypto.CryptoModuleMetadata

/**
 * Step 0 placeholder contract establishing `:core:vault` and verifying its dependency on `:core:crypto`.
 * KDBX 4.1 parsing, atomic writes, and conflict-free entry merge are implemented in later steps.
 */
object VaultModuleMetadata {
    const val MODULE_NAME: String = "core:vault"
    const val VAULT_FORMAT_VERSION: String = "KDBX 4.1"
    const val REQUIRED_DEK_SIZE_BITS: Int = CryptoModuleMetadata.DEK_SIZE_BITS
}

/**
 * Marker interface for future vault repository contracts.
 */
interface VaultRepositoryContract
