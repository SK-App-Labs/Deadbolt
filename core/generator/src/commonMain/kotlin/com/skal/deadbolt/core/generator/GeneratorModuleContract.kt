package com.skal.deadbolt.core.generator

import com.skal.deadbolt.core.crypto.CryptoModuleMetadata

/**
 * Step 0 placeholder contract establishing `:core:generator` and verifying its dependency on `:core:crypto`.
 * CSPRNG-backed password and Diceware passphrase generators are implemented in later steps.
 */
object GeneratorModuleMetadata {
    const val MODULE_NAME: String = "core:generator"
    const val CRYPTO_DEPENDENCY: String = CryptoModuleMetadata.MODULE_NAME
}

/**
 * Marker interface for future secret generator contracts.
 */
interface SecretGeneratorContract
