package com.skal.deadbolt.core.vault

import kotlin.test.Test
import kotlin.test.assertEquals

class VaultModuleSmokeTest {

    @Test
    fun vaultModuleMetadataAndCryptoDependencyAreWired() {
        assertEquals("core:vault", VaultModuleMetadata.MODULE_NAME)
        assertEquals("KDBX 4.1", VaultModuleMetadata.VAULT_FORMAT_VERSION)
        assertEquals(256, VaultModuleMetadata.REQUIRED_DEK_SIZE_BITS)
    }
}
