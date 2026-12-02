package com.skal.deadbolt.core.vault

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.primitives.Argon2Params
import com.skal.deadbolt.core.crypto.primitives.Argon2Variant
import com.skal.deadbolt.core.vault.kdbx.KdbxCodec
import com.skal.deadbolt.core.vault.kdbx.KdbxWriteOptions
import com.skal.deadbolt.core.vault.kdbx.VaultCredentials
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultEntry
import com.skal.deadbolt.core.vault.model.VaultTimes
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.ops.VaultMutator
import com.skal.deadbolt.core.vault.storage.JvmAtomicFileStorage
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class JvmAtomicFileStorageTest {

    @Test
    fun atomicWritePersistsVerifiedKdbxAndPreservesOriginalOnVerificationFailure() {
        val tempDir = Files.createTempDirectory("deadbolt-atomic-test")
        try {
            val targetPath = tempDir.resolve("vault.kdbx")
            val storage = JvmAtomicFileStorage(targetPath)
            assertFalse(storage.exists())

            val codec = KdbxCodec()
            val fastKdf = Argon2Params(Argon2Variant.ARGON2_ID, memoryKiB = 64, iterations = 1, parallelism = 1)
            val creds = VaultCredentials(SecretChars.adopt("AtomicPass!".toCharArray()))

            val v0 = Vault.createEmpty(nowEpochSeconds = 1_700_000_000L)
            val entryUuid = VaultUuid.random()
            val entry = VaultEntry(
                uuid = entryUuid,
                times = VaultTimes.now(1_700_000_000L),
                title = "Initial Entry",
                password = SecretChars.adopt("pw-initial".toCharArray())
            )
            val v1 = VaultMutator.addEntry(v0, entry, nowEpochSeconds = 1_700_000_000L)
            v0.close()
            entry.close()

            try {
                val originalBytes = codec.write(v1, creds, KdbxWriteOptions(kdfParams = fastKdf))
                storage.writeAtomically(originalBytes) { written ->
                    codec.verifyContainerIntegrity(written, creds)
                }

                assertTrue(storage.exists())
                assertContentEquals(originalBytes, storage.readBytes())

                // No leftover temp files in directory
                val filesAfterSuccess = Files.list(tempDir).use { it.toList() }
                assertEquals(listOf(targetPath), filesAfterSuccess)

                // Attempt a write whose verifyWritten fails -> must abort BEFORE rename,
                // preserve originalBytes on disk, and clean up temp file
                val candidateNewBytes = "corrupt-candidate".encodeToByteArray()
                assertFailsWith<VaultStorageException> {
                    storage.writeAtomically(candidateNewBytes) { written ->
                        codec.verifyContainerIntegrity(written, creds)
                    }
                }

                assertContentEquals(originalBytes, storage.readBytes())
                val filesAfterFailure = Files.list(tempDir).use { it.toList() }
                assertEquals(listOf(targetPath), filesAfterFailure)

                // Verify live file on disk still decrypts cleanly
                codec.read(storage.readBytes(), creds).use { loaded ->
                    assertEquals(
                        "pw-initial",
                        loaded.rootGroup.findEntry(entryUuid)!!.password.useChars { it.concatToString() }
                    )
                }
            } finally {
                v1.close()
                creds.close()
            }
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }
}
