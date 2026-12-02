package com.skal.deadbolt.core.platform

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class PlatformModuleSmokeTest {

    @Test
    fun platformModuleMetadataAndBackendAreWired() {
        assertEquals("core:platform", PlatformModuleMetadata.MODULE_NAME)
        assertEquals("core:crypto", PlatformModuleMetadata.CRYPTO_DEPENDENCY)
        assertEquals(30, PlatformModuleMetadata.CLIPBOARD_AUTO_WIPE_SECONDS)
        assertTrue(platformSecurityBackend.isNotBlank())
    }
}
