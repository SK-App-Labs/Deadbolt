package com.skal.deadbolt.core.crypto

/**
 * Step 0 placeholder contract establishing the headless `:core:crypto` module boundary.
 * Cryptographic primitives (Argon2id, AEAD, CSPRNG, zeroizing buffers) are implemented in later steps.
 */
object CryptoModuleMetadata {
    const val MODULE_NAME: String = "core:crypto"
    const val DEK_SIZE_BITS: Int = 256
    const val DEFAULT_ARGON2_MIN_MEMORY_MIB: Int = 19
    const val DEFAULT_ARGON2_MAX_MEMORY_MIB: Int = 32
}

/**
 * Marker interface for future cryptographic engine contracts.
 */
interface CryptoEngineContract

/**
 * Identifies the platform cryptographic provider backend bound by `androidMain` / `iosMain`.
 */
expect val cryptoPlatformTarget: String
