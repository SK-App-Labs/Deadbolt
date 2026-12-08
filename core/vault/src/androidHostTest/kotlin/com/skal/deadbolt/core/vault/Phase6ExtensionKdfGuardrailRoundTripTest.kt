package com.skal.deadbolt.core.vault

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.primitives.Argon2Params
import com.skal.deadbolt.core.crypto.primitives.Argon2Variant
import com.skal.deadbolt.core.vault.autofill.ExtensionKdfCheck
import com.skal.deadbolt.core.vault.autofill.VaultExtensionGuard
import com.skal.deadbolt.core.vault.kdbx.KdbxCodec
import com.skal.deadbolt.core.vault.kdbx.KdbxWriteOptions
import com.skal.deadbolt.core.vault.kdbx.VaultCredentials
import com.skal.deadbolt.core.vault.model.Vault
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

class Phase6ExtensionKdfGuardrailRoundTripTest {

    private val now = 1_700_000_000L

    @Test
    fun extensionKdfGuardrailAllowsUpTo48MiBAndRejects64MiB() {
        val vault = Vault.createEmpty("KdfGuardTest", nowEpochSeconds = now)
        val codec = KdbxCodec()

        vault.use { v ->
            val mobileBytes = VaultCredentials(
                masterPassword = SecretChars.wrapCopy("guard-pw-1".toCharArray())
            ).use { creds ->
                codec.write(
                    vault = v,
                    credentials = creds,
                    options = KdbxWriteOptions(kdfParams = Argon2Params.DEFAULT_MOBILE)
                )
            }
            val mobileCheck = VaultExtensionGuard.inspectHeaderForExtension(mobileBytes, codec)
            assertIs<ExtensionKdfCheck.Allowed>(mobileCheck)
            assertEquals(Argon2Params.DEFAULT_MOBILE.memoryKiB, mobileCheck.metadata.kdfParams.memoryKiB)

            val highMemParams = Argon2Params(
                variant = Argon2Variant.ARGON2_ID,
                memoryKiB = 65_536, // 64 MiB > 48 MiB limit
                iterations = 2,
                parallelism = 1
            )
            val highMemBytes = VaultCredentials(
                masterPassword = SecretChars.wrapCopy("guard-pw-2".toCharArray())
            ).use { creds ->
                codec.write(
                    vault = v,
                    credentials = creds,
                    options = KdbxWriteOptions(kdfParams = highMemParams)
                )
            }
            val highCheck = VaultExtensionGuard.inspectHeaderForExtension(highMemBytes, codec)
            assertIs<ExtensionKdfCheck.MemoryTooHigh>(highCheck)
            assertEquals(65_536, highCheck.requiredMemoryKiB)
            assertEquals(VaultExtensionGuard.MAX_EXTENSION_KDF_MEMORY_KIB, highCheck.maxSupportedKiB)
            assertTrue(highCheck.requiredMemoryKiB > highCheck.maxSupportedKiB)
        }
    }
}
