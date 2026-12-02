package com.skal.deadbolt.core.vault

import com.skal.deadbolt.core.crypto.envelope.SecretKey128
import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.primitives.Argon2Params
import com.skal.deadbolt.core.crypto.primitives.Argon2Variant
import com.skal.deadbolt.core.vault.kdbx.KdbxCipher
import com.skal.deadbolt.core.vault.kdbx.KdbxCodec
import com.skal.deadbolt.core.vault.kdbx.KdbxCompression
import com.skal.deadbolt.core.vault.kdbx.KdbxWriteOptions
import com.skal.deadbolt.core.vault.kdbx.VaultCredentials
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultEntry
import com.skal.deadbolt.core.vault.model.VaultTimes
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.ops.VaultMutator
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull

class VaultCredentialsCompositeKeyTest {

    private val codec = KdbxCodec()
    private val fastOptions = KdbxWriteOptions(
        cipher = KdbxCipher.CHACHA20,
        compression = KdbxCompression.GZIP,
        kdfParams = Argon2Params(Argon2Variant.ARGON2_ID, memoryKiB = 1024, iterations = 1, parallelism = 1)
    )

    @Test
    fun vaultCreatedWithPasswordAndSecretKeyOpensAndResavesWithPrecomposedCompositeKey() {
        val t0 = 1_781_000_000L
        val secretKey = SecretKey128.generate()
        val entryUuid = VaultUuid.random()

        try {
            val initialVault = Vault.createEmpty("Composite Test", nowEpochSeconds = t0)
            val originalCreds = VaultCredentials(
                masterPassword = SecretChars.wrapCopy("correct-horse-battery-staple".toCharArray()),
                secretKey128 = SecretBytes.adopt(secretKey.copyBytes())
            )

            // Derive 32-byte composite key (what StrongBox/TEE wraps)
            val derivedCompositeKey = originalCreds.composeCompositeKey()
            val v1Bytes = codec.write(initialVault, originalCreds, fastOptions)
            initialVault.close()
            originalCreds.close()

            // Open and mutate+resave using ONLY VaultCredentials.fromCompositeKey(...)
            val v2Bytes = VaultCredentials.fromCompositeKey(derivedCompositeKey).use { bioCreds ->
                codec.read(v1Bytes, bioCreds).use { opened ->
                    assertEquals("Composite Test", opened.meta.databaseName)
                    val newEntry = VaultEntry(
                        uuid = entryUuid,
                        times = VaultTimes.now(t0 + 10),
                        title = "Added Under Biometric Session",
                        password = SecretChars.wrapCopy("bio-added-secret".toCharArray())
                    )
                    val mutated = try {
                        VaultMutator.addEntry(opened, newEntry, nowEpochSeconds = t0 + 10)
                    } finally {
                        newEntry.close()
                    }
                    mutated.use { m -> codec.write(m, bioCreds, fastOptions) }
                }
            }
            derivedCompositeKey.close()

            // Verify vault re-saved via composite key STILL opens cleanly with original Master Password + SecretKey128
            VaultCredentials(
                masterPassword = SecretChars.wrapCopy("correct-horse-battery-staple".toCharArray()),
                secretKey128 = SecretBytes.adopt(secretKey.copyBytes())
            ).use { rawCreds ->
                codec.read(v2Bytes, rawCreds).use { reopened ->
                    val entry = assertNotNull(reopened.rootGroup.findEntry(entryUuid))
                    assertContentEquals("bio-added-secret".toCharArray(), entry.password.copyChars())
                }
            }
        } finally {
            secretKey.close()
        }
    }

    @Test
    fun fromCompositeKeyRejectsWrongLength() {
        SecretBytes.wrapCopy(ByteArray(16) { 0x01 }).use { shortKey ->
            assertFailsWith<IllegalArgumentException> {
                VaultCredentials.fromCompositeKey(shortKey)
            }
        }
    }
}
