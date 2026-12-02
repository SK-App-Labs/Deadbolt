package com.skal.deadbolt.core.crypto

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class CryptoModuleSmokeTest {

    @Test
    fun cryptoModuleMetadataAndPlatformTargetAreConfigured() {
        assertEquals("core:crypto", CryptoModuleMetadata.MODULE_NAME)
        assertEquals(256, CryptoModuleMetadata.DEK_SIZE_BITS)
        assertTrue(CryptoModuleMetadata.DEFAULT_ARGON2_MIN_MEMORY_MIB in 19..32)
        assertTrue(CryptoModuleMetadata.DEFAULT_ARGON2_MAX_MEMORY_MIB in 19..32)
        assertTrue(cryptoPlatformTarget.isNotBlank())
    }
}
