package com.skal.deadbolt.core.generator

import kotlin.test.Test
import kotlin.test.assertEquals

class GeneratorModuleSmokeTest {

    @Test
    fun generatorModuleMetadataAndCryptoDependencyAreWired() {
        assertEquals("core:generator", GeneratorModuleMetadata.MODULE_NAME)
        assertEquals("core:crypto", GeneratorModuleMetadata.CRYPTO_DEPENDENCY)
    }
}
