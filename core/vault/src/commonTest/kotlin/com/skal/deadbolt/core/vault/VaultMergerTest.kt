package com.skal.deadbolt.core.vault

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.vault.merge.ConflictResolution
import com.skal.deadbolt.core.vault.merge.VaultMerger
import com.skal.deadbolt.core.vault.model.GeneratorHistoryRecord
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultAttachment
import com.skal.deadbolt.core.vault.model.VaultEntry
import com.skal.deadbolt.core.vault.model.VaultTimes
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.ops.VaultMutator
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class VaultMergerTest {

    private fun entry(
        uuid: VaultUuid,
        title: String,
        password: String,
        modifiedAt: Long,
        username: String = "user"
    ): VaultEntry = VaultEntry(
        uuid = uuid,
        times = VaultTimes(
            creationTime = 1000L,
            lastModificationTime = modifiedAt,
            lastAccessTime = modifiedAt,
            locationChanged = 1000L
        ),
        title = title,
        username = username,
        password = SecretChars.adopt(password.toCharArray())
    )

    @Test
    fun diffIsPureAndHandlesRemoteOnlyFastForwardAndDeletePropagation() {
        val sharedUuid = VaultUuid.random()
        val deletedUuid = VaultUuid.random()
        val remoteOnlyUuid = VaultUuid.random()

        val base0 = Vault.createEmpty(nowEpochSeconds = 1000L)
        val eShared = entry(sharedUuid, "Email", "pass-v1", 1000L)
        val eDeleted = entry(deletedUuid, "OldSite", "old-pw", 1000L)
        val base1 = VaultMutator.addEntry(base0, eShared, nowEpochSeconds = 1000L)
        val local = VaultMutator.addEntry(base1, eDeleted, nowEpochSeconds = 1000L)
        base0.close()
        base1.close()
        eShared.close()
        eDeleted.close()

        // Clone to remote, then fast-forward shared, delete eDeleted, and add remoteOnly
        var remote = local.deepCopy()
        remote = VaultMutator.updateEntry(remote, sharedUuid, nowEpochSeconds = 2000L) { cur ->
            cur.deepCopy(password = SecretChars.adopt("pass-v2".toCharArray()))
        }.also { remote.close() }
        remote = VaultMutator.permanentlyDelete(remote, deletedUuid, nowEpochSeconds = 2100L)
            .also { remote.close() }
        val eRemoteOnly = entry(remoteOnlyUuid, "CloudNote", "cloud-pw", 2200L)
        remote = VaultMutator.addEntry(remote, eRemoteOnly, nowEpochSeconds = 2200L)
            .also { remote.close() }
        eRemoteOnly.close()

        val diff = VaultMerger.diff(local, remote)
        assertTrue(diff.hasChanges)
        assertEquals(listOf(remoteOnlyUuid), diff.entriesOnlyInRemote)
        assertEquals(listOf(sharedUuid), diff.fastForwardUpdates)
        assertEquals(listOf(deletedUuid), diff.entriesDeletedRemotely)
        assertTrue(diff.conflicts.isEmpty())

        // Verify local was not mutated by diff()
        assertNotNull(local.rootGroup.findEntry(deletedUuid))
        assertEquals("pass-v1", local.rootGroup.findEntry(sharedUuid)!!.password.useChars { it.concatToString() })

        val merge = VaultMerger.applyMerge(local, remote)
        assertEquals(1, merge.addedCount)
        assertEquals(1, merge.fastForwardedCount)
        assertEquals(1, merge.deletedCount)
        assertEquals(0, merge.resolvedConflictsCount)
        assertNull(merge.mergedVault.rootGroup.findEntry(deletedUuid))
        assertNotNull(merge.mergedVault.rootGroup.findEntry(remoteOnlyUuid))
        assertEquals(
            "pass-v2",
            merge.mergedVault.rootGroup.findEntry(sharedUuid)!!.password.useChars { it.concatToString() }
        )

        // Second merge is an idempotent no-op
        val secondDiff = VaultMerger.diff(merge.mergedVault, remote)
        assertFalse(secondDiff.hasChanges)

        local.close()
        remote.close()
        merge.mergedVault.close()
    }

    @Test
    fun editAfterDeleteResurrectsModifiedEntryInsteadOfPropagatingDeletion() {
        val uuid = VaultUuid.random()
        val base0 = Vault.createEmpty(nowEpochSeconds = 1000L)
        val e = entry(uuid, "Account", "v1", 1000L)
        val base = VaultMutator.addEntry(base0, e, nowEpochSeconds = 1000L)
        base0.close()
        e.close()

        // Remote deletes at t=1500
        val remote = VaultMutator.permanentlyDelete(base, uuid, nowEpochSeconds = 1500L)
        // Local edits AFTER deletion at t=2000
        val local = VaultMutator.updateEntry(base, uuid, nowEpochSeconds = 2000L) { cur ->
            cur.deepCopy(password = SecretChars.adopt("resurrected-pw".toCharArray()))
        }
        base.close()

        val diff = VaultMerger.diff(local, remote)
        assertEquals(listOf(uuid), diff.entriesResurrectedLocally)
        assertTrue(diff.entriesDeletedRemotely.isEmpty())

        val merged = VaultMerger.applyMerge(local, remote)
        val surviving = merged.mergedVault.rootGroup.findEntry(uuid)
        assertNotNull(surviving)
        assertEquals("resurrected-pw", surviving.password.useChars { it.concatToString() })
        // Tombstone must not remain for resurrected UUID
        assertTrue(merged.mergedVault.deletedObjects.none { it.uuid == uuid })

        local.close()
        remote.close()
        merged.mergedVault.close()
    }

    @Test
    fun allFourConflictResolutionModesPreservePasswordsAndArchiveOrDuplicate() {
        val uuid = VaultUuid.random()
        val base0 = Vault.createEmpty(nowEpochSeconds = 1000L)
        val e = entry(uuid, "Portal", "v0", 1000L)
        val base = VaultMutator.addEntry(base0, e, nowEpochSeconds = 1000L)
        base0.close()
        e.close()

        // Divergent edits on local (t=2000) and remote (t=3000, newer)
        val local = VaultMutator.updateEntry(base, uuid, nowEpochSeconds = 2000L) { cur ->
            cur.deepCopy(password = SecretChars.adopt("local-pw".toCharArray()))
        }
        val remote = VaultMutator.updateEntry(base, uuid, nowEpochSeconds = 3000L) { cur ->
            cur.deepCopy(password = SecretChars.adopt("remote-pw".toCharArray()))
        }
        base.close()

        val diff = VaultMerger.diff(local, remote)
        assertEquals(1, diff.conflicts.size)
        assertTrue("Password" in diff.conflicts.single().changedFields)

        // 1. KEEP_NEWER_ARCHIVE_OLDER (remote wins at t=3000, local-pw archived in history)
        val mNewer = VaultMerger.applyMerge(
            local,
            remote,
            mapOf(uuid to ConflictResolution.KEEP_NEWER_ARCHIVE_OLDER)
        )
        val newerEntry = mNewer.mergedVault.rootGroup.findEntry(uuid)!!
        assertEquals("remote-pw", newerEntry.password.useChars { it.concatToString() })
        assertTrue(newerEntry.history.any { it.password.useChars { c -> c.concatToString() } == "local-pw" })
        mNewer.mergedVault.close()

        // 2. KEEP_LOCAL_ARCHIVE_REMOTE (and verify repeat merge idempotency even when remote was newer)
        val mLocal = VaultMerger.applyMerge(
            local,
            remote,
            mapOf(uuid to ConflictResolution.KEEP_LOCAL_ARCHIVE_REMOTE)
        )
        val localKept = mLocal.mergedVault.rootGroup.findEntry(uuid)!!
        assertEquals("local-pw", localKept.password.useChars { it.concatToString() })
        assertTrue(localKept.history.any { it.password.useChars { c -> c.concatToString() } == "remote-pw" })
        val repeatLocalDiff = VaultMerger.diff(mLocal.mergedVault, remote)
        assertFalse(repeatLocalDiff.hasChanges)
        mLocal.mergedVault.close()

        // 3. KEEP_REMOTE_ARCHIVE_LOCAL
        val mRemote = VaultMerger.applyMerge(
            local,
            remote,
            mapOf(uuid to ConflictResolution.KEEP_REMOTE_ARCHIVE_LOCAL)
        )
        val remoteKept = mRemote.mergedVault.rootGroup.findEntry(uuid)!!
        assertEquals("remote-pw", remoteKept.password.useChars { it.concatToString() })
        assertTrue(remoteKept.history.any { it.password.useChars { c -> c.concatToString() } == "local-pw" })
        mRemote.mergedVault.close()

        // 4. KEEP_BOTH_AS_DUPLICATE + idempotency on repeat merge
        val mBoth = VaultMerger.applyMerge(
            local,
            remote,
            mapOf(uuid to ConflictResolution.KEEP_BOTH_AS_DUPLICATE)
        )
        assertEquals(1, mBoth.createdDuplicates.size)
        val dupUuid = mBoth.createdDuplicates.single()
        val orig = mBoth.mergedVault.rootGroup.findEntry(uuid)!!
        val dup = mBoth.mergedVault.rootGroup.findEntry(dupUuid)!!
        assertEquals("local-pw", orig.password.useChars { it.concatToString() })
        assertEquals("remote-pw", dup.password.useChars { it.concatToString() })
        assertTrue(dup.title.endsWith("(Conflict Copy)"))

        val repeatDiff = VaultMerger.diff(mBoth.mergedVault, remote)
        assertTrue(repeatDiff.conflicts.isEmpty())

        local.close()
        remote.close()
        mBoth.mergedVault.close()
    }

    @Test
    fun mergeRemapsConflictingAttachmentRefsAndPrunesGeneratorHistory() {
        val localEntryUuid = VaultUuid.random()
        val remoteEntryUuid = VaultUuid.random()

        val l0 = Vault.createEmpty(nowEpochSeconds = 1000L)
        val lEntry = VaultEntry(
            uuid = localEntryUuid,
            times = VaultTimes.now(1000L),
            title = "LocalDoc",
            attachmentRefs = mapOf("local.bin" to "0")
        )
        val l1 = VaultMutator.addEntry(l0, lEntry, nowEpochSeconds = 1000L)
        l0.close()
        lEntry.close()

        val local = Vault(
            meta = l1.meta,
            rootGroup = l1.rootGroup.deepCopy(),
            attachments = mapOf("0" to VaultAttachment(SecretBytes.adopt(byteArrayOf(1, 2, 3)))),
            generatorHistory = listOf(
                GeneratorHistoryRecord(
                    id = VaultUuid.random(),
                    createdAtEpochSeconds = 5000L,
                    secret = SecretChars.adopt("g-local".toCharArray()),
                    mode = "random",
                    entropyBits = 64.0
                )
            )
        )
        l1.close()

        val r0 = Vault.createEmpty(nowEpochSeconds = 1000L)
        val rEntry = VaultEntry(
            uuid = remoteEntryUuid,
            times = VaultTimes.now(2000L),
            title = "RemoteDoc",
            attachmentRefs = mapOf("remote.bin" to "0")
        )
        val r1 = VaultMutator.addEntry(r0, rEntry, nowEpochSeconds = 2000L)
        r0.close()
        rEntry.close()

        val remote = Vault(
            meta = r1.meta,
            rootGroup = r1.rootGroup.deepCopy(),
            attachments = mapOf("0" to VaultAttachment(SecretBytes.adopt(byteArrayOf(9, 8, 7)))),
            generatorHistory = listOf(
                GeneratorHistoryRecord(
                    id = VaultUuid.random(),
                    createdAtEpochSeconds = 6000L,
                    secret = SecretChars.adopt("g-remote".toCharArray()),
                    mode = "random",
                    entropyBits = 70.0
                )
            )
        )
        r1.close()

        val merged = VaultMerger.applyMerge(local, remote, nowEpochSeconds = 6000L)
        val mergedLocalEntry = merged.mergedVault.rootGroup.findEntry(localEntryUuid)!!
        val mergedRemoteEntry = merged.mergedVault.rootGroup.findEntry(remoteEntryUuid)!!
        val refA = mergedLocalEntry.attachmentRefs["local.bin"]!!
        val refB = mergedRemoteEntry.attachmentRefs["remote.bin"]!!
        assertEquals("0", refA)
        assertEquals("1", refB)
        assertContentEquals(byteArrayOf(1, 2, 3), merged.mergedVault.attachments[refA]!!.data.copyBytes())
        assertContentEquals(byteArrayOf(9, 8, 7), merged.mergedVault.attachments[refB]!!.data.copyBytes())
        assertEquals(2, merged.mergedVault.generatorHistory.size)

        local.close()
        remote.close()
        merged.mergedVault.close()
    }
}
