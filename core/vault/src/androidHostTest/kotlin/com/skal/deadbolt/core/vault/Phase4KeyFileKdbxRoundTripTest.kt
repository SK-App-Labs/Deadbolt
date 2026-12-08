package com.skal.deadbolt.core.vault

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.primitives.Argon2Params
import com.skal.deadbolt.core.crypto.primitives.Argon2Variant
import com.skal.deadbolt.core.vault.kdbx.KdbxCipher
import com.skal.deadbolt.core.vault.kdbx.KdbxCodec
import com.skal.deadbolt.core.vault.kdbx.KdbxCompression
import com.skal.deadbolt.core.vault.kdbx.KdbxWriteOptions
import com.skal.deadbolt.core.vault.kdbx.KeyFileGenerator
import com.skal.deadbolt.core.vault.kdbx.VaultCredentials
import com.skal.deadbolt.core.vault.model.Vault
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class Phase4KeyFileKdbxRoundTripTest {

    private val fastOptions = KdbxWriteOptions(
        cipher = KdbxCipher.CHACHA20,
        compression = KdbxCompression.GZIP,
        kdfParams = Argon2Params(
            variant = Argon2Variant.ARGON2_ID,
            memoryKiB = 64,
            iterations = 1,
            parallelism = 1
        )
    )

    @Test
    fun keyFileGeneratorProducesValidXmlV2ThatRoundTripsWithKdbxCodec() {
        val generated = KeyFileGenerator.generateKeyFileXmlV2()
        try {
            val rawBytes = generated.copyBytes()
            try {
                val vault = Vault.createEmpty("KeyFile Vault", nowEpochSeconds = 1_750_000_000L)
                val codec = KdbxCodec()
                val kdbxBytes = VaultCredentials(
                    masterPassword = SecretChars.wrapCopy("correct-horse-battery".toCharArray()),
                    keyFileRawBytes = SecretBytes.wrapCopy(rawBytes)
                ).use { creds ->
                    codec.write(vault, creds, fastOptions)
                }
                vault.close()

                val reopened = VaultCredentials(
                    masterPassword = SecretChars.wrapCopy("correct-horse-battery".toCharArray()),
                    keyFileRawBytes = SecretBytes.wrapCopy(rawBytes)
                ).use { creds ->
                    codec.read(kdbxBytes, creds)
                }
                reopened.use {
                    assertEquals("KeyFile Vault", it.meta.databaseName)
                }
            } finally {
                rawBytes.fill(0)
            }
        } finally {
            generated.close()
        }
        assertTrue(generated.isDestroyed)
    }
}
