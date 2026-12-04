package com.skal.deadbolt.core.platform

import com.skal.deadbolt.core.platform.storage.AtomicByteStore
import com.skal.deadbolt.core.platform.storage.BackupState
import com.skal.deadbolt.core.platform.storage.BackupStateTracker
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class BackupStateTrackerTest {

    @Test
    fun tracksMutationsResetsOnExportAndReloadsCleanly() {
        val backingStore = MemoryByteStore()
        val tracker1 = BackupStateTracker(backingStore)

        assertEquals(BackupState(), tracker1.state.value)
        tracker1.recordVaultMutation()
        tracker1.recordVaultMutation()
        assertEquals(2, tracker1.state.value.changesSinceLastExport)
        assertNull(tracker1.state.value.lastExportEpochSeconds)

        // Reload from persisted store
        val tracker2 = BackupStateTracker(backingStore)
        assertEquals(2, tracker2.state.value.changesSinceLastExport)

        tracker2.recordExportSuccess(1_781_526_645L, "deadbolt-backup-2026-06-15-1230.kdbx")
        assertEquals(0, tracker2.state.value.changesSinceLastExport)
        assertEquals(1_781_526_645L, tracker2.state.value.lastExportEpochSeconds)
        assertEquals("deadbolt-backup-2026-06-15-1230.kdbx", tracker2.state.value.lastExportFileName)

        // Third reload verifies persisted export metadata
        val tracker3 = BackupStateTracker(backingStore)
        assertEquals(tracker2.state.value, tracker3.state.value)
    }

    private class MemoryByteStore : AtomicByteStore {
        private var bytes: ByteArray? = null
        override fun readAllBytes(): ByteArray? = bytes?.copyOf()
        override fun writeAtomic(bytes: ByteArray, verifyBeforeCommit: (ByteArray) -> Unit) {
            val copy = bytes.copyOf()
            try {
                verifyBeforeCommit(copy)
            } finally {
                copy.fill(0)
            }
            this.bytes = bytes.copyOf()
        }
        override fun delete() { bytes = null }
        override fun exists(): Boolean = bytes != null
    }
}
