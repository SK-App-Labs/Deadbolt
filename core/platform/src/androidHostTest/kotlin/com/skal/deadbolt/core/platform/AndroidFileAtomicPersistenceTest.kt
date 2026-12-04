package com.skal.deadbolt.core.platform

import com.skal.deadbolt.core.platform.biometrics.AtomicBiometricBlobStore
import com.skal.deadbolt.core.platform.biometrics.BiometricWrappedDek
import com.skal.deadbolt.core.platform.biometrics.HardwareSecurityTier
import com.skal.deadbolt.core.platform.storage.AndroidFileAtomicByteStore
import com.skal.deadbolt.core.platform.storage.BackupStateTracker
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class AndroidFileAtomicPersistenceTest {

    @Test
    fun backupStateAndBiometricBlobPersistAtomicallyInTempDirectory() {
        val tempDir = Files.createTempDirectory("deadbolt-platform-atomic").toFile()
        try {
            // 1. BackupStateTracker atomic disk round-trip
            val backupFile = File(tempDir, "backup_state.bin")
            val store = AndroidFileAtomicByteStore(backupFile)
            val tracker1 = BackupStateTracker(store)
            tracker1.recordVaultMutation()
            tracker1.recordVaultMutation()
            tracker1.recordVaultMutation()

            val tracker2 = BackupStateTracker(store)
            assertEquals(3, tracker2.state.value.changesSinceLastExport)

            tracker2.recordExportSuccess(1_781_526_645L, "deadbolt-backup-2026-06-15-1230.kdbx")
            val tracker3 = BackupStateTracker(store)
            assertEquals(0, tracker3.state.value.changesSinceLastExport)
            assertEquals("deadbolt-backup-2026-06-15-1230.kdbx", tracker3.state.value.lastExportFileName)

            // 2. BiometricBlobStore atomic disk round-trip & clear
            val blobFile = File(tempDir, "biometric_dek.bin")
            val blobStore = AtomicBiometricBlobStore(AndroidFileAtomicByteStore(blobFile))
            val wrapped = BiometricWrappedDek(
                keyAlias = "deadbolt_test_key",
                tier = HardwareSecurityTier.STRONGBOX,
                iv = ByteArray(12) { 0x22 },
                ciphertextWithTag = ByteArray(48) { 0x33 }
            )
            blobStore.save(wrapped)
            assertEquals(wrapped, blobStore.load())
            blobStore.clear()
            assertNull(blobStore.load())

            // Verify zero leftover .tmp files
            val leftoverTemps = tempDir.listFiles()?.filter { it.name.endsWith(".tmp") }.orEmpty()
            assertTrue(leftoverTemps.isEmpty())
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun preCommitVerificationFailurePreservesExistingTargetFile() {
        val tempDir = Files.createTempDirectory("deadbolt-atomic-verify").toFile()
        try {
            val target = File(tempDir, "deadbolt.kdbx")
            val store = AndroidFileAtomicByteStore(target)
            val original = "ORIGINAL_VALID_KDBX".encodeToByteArray()
            store.writeAtomic(original)

            val candidate = "NEW_CORRUPT_KDBX".encodeToByteArray()
            var threw = false
            try {
                store.writeAtomic(candidate) {
                    throw IllegalStateException("Simulated pre-commit HMAC/header verification failure")
                }
            } catch (_: IllegalStateException) {
                threw = true
            }
            assertTrue(threw)
            assertEquals("ORIGINAL_VALID_KDBX", store.readAllBytes()?.decodeToString())

            val leftoverTemps = tempDir.listFiles()?.filter { it.name.endsWith(".tmp") }.orEmpty()
            assertTrue(leftoverTemps.isEmpty())
        } finally {
            tempDir.deleteRecursively()
        }
    }
}
