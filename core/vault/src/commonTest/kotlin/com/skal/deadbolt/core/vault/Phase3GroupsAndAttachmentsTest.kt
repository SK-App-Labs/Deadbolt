package com.skal.deadbolt.core.vault

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.vault.merge.VaultMerger
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultEntry
import com.skal.deadbolt.core.vault.model.VaultTimes
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.ops.VaultMutator
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class Phase3GroupsAndAttachmentsTest {

    @Test
    fun groupCrudValidatesTreeIntegrityCyclePreventionAndTombstones() {
        val now = 1_750_000_000L
        val v0 = Vault.createEmpty(databaseName = "Org Vault", nowEpochSeconds = now)
        val workId = VaultUuid.random()
        val cloudId = VaultUuid.random()
        val personalId = VaultUuid.random()
        val entryId = VaultUuid.random()

        var v1: Vault? = null
        var v2: Vault? = null
        var v3: Vault? = null
        var v4: Vault? = null
        var v5: Vault? = null
        var v6: Vault? = null
        var v7: Vault? = null
        var v8: Vault? = null
        var v9: Vault? = null
        val sampleEntry = VaultEntry(
            uuid = entryId,
            times = VaultTimes.now(now),
            title = "AWS Console",
            username = "admin",
            password = SecretChars.wrapCopy("Cloud#Pass!2026".toCharArray())
        )

        try {
            v1 = VaultMutator.createGroup(v0, "Work", groupUuid = workId, nowEpochSeconds = now + 1)
            v2 = VaultMutator.createGroup(
                v1,
                "Cloud",
                parentGroupUuid = workId,
                groupUuid = cloudId,
                nowEpochSeconds = now + 2
            )
            v3 = VaultMutator.createGroup(v2, "Personal", groupUuid = personalId, nowEpochSeconds = now + 3)

            assertEquals(listOf("Org Vault", "Work", "Cloud"), v3.rootGroup.findGroupPath(cloudId))
            assertEquals(workId, v3.rootGroup.findGroupParentUuid(cloudId))

            // Cycle prevention: moving Work into itself or into child Cloud must fail
            assertFailsWith<IllegalArgumentException> {
                VaultMutator.moveGroup(v3, workId, workId, nowEpochSeconds = now + 4).close()
            }
            assertFailsWith<IllegalArgumentException> {
                VaultMutator.moveGroup(v3, workId, cloudId, nowEpochSeconds = now + 4).close()
            }

            // Root & Recycle Bin cannot be moved or deleted or renamed to blank
            val binId = v3.meta.recycleBinUuid!!
            assertFailsWith<IllegalArgumentException> {
                VaultMutator.moveGroup(v3, v3.rootGroup.uuid, personalId, nowEpochSeconds = now + 4).close()
            }
            assertFailsWith<IllegalArgumentException> {
                VaultMutator.deleteGroup(v3, v3.rootGroup.uuid, nowEpochSeconds = now + 4).close()
            }
            assertFailsWith<IllegalArgumentException> {
                VaultMutator.deleteGroup(v3, binId, nowEpochSeconds = now + 4).close()
            }
            assertFailsWith<IllegalArgumentException> {
                VaultMutator.renameGroup(v3, workId, "   ", nowEpochSeconds = now + 4).close()
            }
            assertFailsWith<IllegalArgumentException> {
                VaultMutator.renameGroup(v3, binId, "Renamed Trash", nowEpochSeconds = now + 4).close()
            }

            // Rename & move group + move entry
            v4 = VaultMutator.renameGroup(v3, cloudId, "Infrastructure", nowEpochSeconds = now + 5)
            assertEquals("Infrastructure", v4.rootGroup.findGroup(cloudId)?.name)

            v5 = VaultMutator.addEntry(v4, sampleEntry, targetGroupUuid = personalId, nowEpochSeconds = now + 6)
            assertEquals(personalId, v5.rootGroup.findParentGroupUuid(entryId))

            v6 = VaultMutator.moveEntryToGroup(v5, entryId, cloudId, nowEpochSeconds = now + 7)
            assertEquals(cloudId, v6.rootGroup.findParentGroupUuid(entryId))

            // Move Work (with Infrastructure + entry inside) under Personal
            v7 = VaultMutator.moveGroup(v6, workId, personalId, nowEpochSeconds = now + 8)
            assertEquals(personalId, v7.rootGroup.findGroupParentUuid(workId))
            assertEquals(
                listOf("Org Vault", "Personal", "Work", "Infrastructure"),
                v7.rootGroup.findGroupPath(cloudId)
            )
            assertEquals(cloudId, v7.rootGroup.findParentGroupUuid(entryId))

            // Soft-delete Personal -> moves subtree into Recycle Bin
            v8 = VaultMutator.deleteGroup(v7, personalId, permanent = false, nowEpochSeconds = now + 9)
            assertTrue(v8.isGroupInRecycleBin(personalId))
            assertTrue(v8.isGroupInRecycleBin(workId))
            assertTrue(v8.isGroupInRecycleBin(cloudId))
            assertNotNull(v8.rootGroup.findEntry(entryId))

            // Permanent delete records tombstones for group, all descendant subgroups, and descendant entries
            v9 = VaultMutator.deleteGroup(v8, personalId, permanent = true, nowEpochSeconds = now + 10)
            assertNull(v9.rootGroup.findGroup(personalId))
            assertNull(v9.rootGroup.findGroup(workId))
            assertNull(v9.rootGroup.findGroup(cloudId))
            assertNull(v9.rootGroup.findEntry(entryId))

            val tombstoneIds = v9.deletedObjects.map { it.uuid }.toSet()
            assertTrue(personalId in tombstoneIds)
            assertTrue(workId in tombstoneIds)
            assertTrue(cloudId in tombstoneIds)
            assertTrue(entryId in tombstoneIds)
        } finally {
            sampleEntry.close()
            listOf(v9, v8, v7, v6, v5, v4, v3, v2, v1, v0).forEach { it?.close() }
        }
    }

    @Test
    fun attachmentsEnforceCapsSanitizationDeduplicationAndHistorySafeGc() {
        val now = 1_750_000_000L
        val v0 = Vault.createEmpty(databaseName = "Binary Vault", nowEpochSeconds = now)
        val entryId = VaultUuid.random()
        val entry = VaultEntry(
            uuid = entryId,
            times = VaultTimes.now(now),
            title = "SSH Key Entry",
            password = SecretChars.wrapCopy("passphrase".toCharArray())
        )

        var v1: Vault? = null
        var v2: Vault? = null
        var v3: Vault? = null
        var v4: Vault? = null
        var v5: Vault? = null
        var v6: Vault? = null
        var v7: Vault? = null

        val keyBytes1 = SecretBytes.wrapCopy("PRIVATE-KEY-V1".encodeToByteArray())
        val keyBytes2 = SecretBytes.wrapCopy("PRIVATE-KEY-V2".encodeToByteArray())
        val tooBig = SecretBytes.adopt(ByteArray(VaultMutator.MAX_ATTACHMENT_BYTES + 1) { 0x5A })
        val emptyBytes = SecretBytes.adopt(ByteArray(0))

        try {
            v1 = VaultMutator.addEntry(v0, entry, nowEpochSeconds = now)

            // Reject empty and oversized attachments
            assertFailsWith<IllegalArgumentException> {
                VaultMutator.attachBinaryToEntry(v1, entryId, "empty.txt", emptyBytes, nowEpochSeconds = now).close()
            }
            assertFailsWith<IllegalArgumentException> {
                VaultMutator.attachBinaryToEntry(v1, entryId, "huge.bin", tooBig, nowEpochSeconds = now).close()
            }

            // Sanitize traversal filename and deduplicate identical filename
            v2 = VaultMutator.attachBinaryToEntry(
                v1,
                entryId,
                "../../secrets/id_ed25519.pem",
                keyBytes1,
                nowEpochSeconds = now + 1
            )
            val entry2 = v2.rootGroup.findEntry(entryId)!!
            assertTrue("id_ed25519.pem" in entry2.attachmentRefs)
            val ref0 = entry2.attachmentRefs.getValue("id_ed25519.pem")
            assertContentEquals("PRIVATE-KEY-V1".encodeToByteArray(), v2.attachments.getValue(ref0).data.copyBytes())

            v3 = VaultMutator.attachBinaryToEntry(
                v2,
                entryId,
                "id_ed25519.pem",
                keyBytes2,
                nowEpochSeconds = now + 2
            )
            val entry3 = v3.rootGroup.findEntry(entryId)!!
            assertTrue("id_ed25519 (1).pem" in entry3.attachmentRefs)
            val ref1 = entry3.attachmentRefs.getValue("id_ed25519 (1).pem")
            assertEquals(2, v3.attachments.size)

            // Remove second attachment while NO history references ref1 -> immediately GC'd
            v4 = VaultMutator.removeAttachmentFromEntry(v3, entryId, "id_ed25519 (1).pem", nowEpochSeconds = now + 3)
            assertFalse("id_ed25519 (1).pem" in v4.rootGroup.findEntry(entryId)!!.attachmentRefs)
            assertFalse(ref1 in v4.attachments)
            assertTrue(ref0 in v4.attachments)

            // Update entry -> creates a history snapshot referencing ref0
            v5 = VaultMutator.updateEntry(v4, entryId, nowEpochSeconds = now + 4) { copy ->
                copy.deepCopy(title = "SSH Key Entry Updated")
            }
            assertEquals(1, v5.rootGroup.findEntry(entryId)!!.history.size)

            // Remove id_ed25519.pem from active entry -> MUST retain ref0 in vault.attachments because history still references it
            v6 = VaultMutator.removeAttachmentFromEntry(v5, entryId, "id_ed25519.pem", nowEpochSeconds = now + 5)
            assertTrue(v6.rootGroup.findEntry(entryId)!!.attachmentRefs.isEmpty())
            assertTrue(ref0 in v6.attachments, "History snapshot still references ref0, so binary must be kept.")

            // Permanently delete entry (and its history) -> ref0 has zero references anywhere -> GC'd!
            v7 = VaultMutator.permanentlyDelete(v6, entryId, nowEpochSeconds = now + 6)
            assertTrue(v7.attachments.isEmpty(), "Orphaned binary must be garbage collected when entry and history are purged.")
        } finally {
            entry.close()
            keyBytes1.close()
            keyBytes2.close()
            tooBig.close()
            emptyBytes.close()
            listOf(v7, v6, v5, v4, v3, v2, v1, v0).forEach { it?.close() }
        }
    }

    @Test
    fun mergePropagatesPermanentGroupDeletionTombstones() {
        val now = 1_750_000_000L
        val folderId = VaultUuid.random()
        val entryId = VaultUuid.random()
        val entry = VaultEntry(
            uuid = entryId,
            times = VaultTimes.now(now),
            title = "Legacy Account",
            password = SecretChars.wrapCopy("pass".toCharArray())
        )

        val base0 = Vault.createEmpty(nowEpochSeconds = now)
        val base1 = VaultMutator.createGroup(base0, "Old Folder", groupUuid = folderId, nowEpochSeconds = now)
        val local = VaultMutator.addEntry(base1, entry, targetGroupUuid = folderId, nowEpochSeconds = now)
        val remoteBeforeDelete = local.deepCopy()
        val remoteDeleted = VaultMutator.deleteGroup(
            remoteBeforeDelete,
            folderId,
            permanent = true,
            nowEpochSeconds = now + 50
        )

        try {
            val merged = VaultMerger.applyMerge(
                local = local,
                remote = remoteDeleted,
                nowEpochSeconds = now + 60
            )
            merged.mergedVault.use { result ->
                assertNull(result.rootGroup.findGroup(folderId))
                assertNull(result.rootGroup.findEntry(entryId))
                assertEquals(1, merged.deletedCount)
            }
        } finally {
            entry.close()
            base0.close()
            base1.close()
            local.close()
            remoteBeforeDelete.close()
            remoteDeleted.close()
        }
    }
}
