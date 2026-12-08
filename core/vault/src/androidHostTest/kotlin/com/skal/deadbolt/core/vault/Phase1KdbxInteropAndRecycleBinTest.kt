package com.skal.deadbolt.core.vault

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.primitives.Argon2Params
import com.skal.deadbolt.core.crypto.primitives.Argon2Variant
import com.skal.deadbolt.core.vault.kdbx.KdbxCodec
import com.skal.deadbolt.core.vault.kdbx.KdbxWriteOptions
import com.skal.deadbolt.core.vault.kdbx.VariantDictionary
import com.skal.deadbolt.core.vault.kdbx.VaultCredentials
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultEntry
import com.skal.deadbolt.core.vault.model.VaultGroup
import com.skal.deadbolt.core.vault.model.VaultMeta
import com.skal.deadbolt.core.vault.model.VaultTimes
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.ops.VaultMutator
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class Phase1KdbxInteropAndRecycleBinTest {

    private val codec = KdbxCodec()

    @Test
    fun publicCustomDataPreservesAllVariantDictionaryTypesAcrossRoundTripAndMutation() {
        val now = 1_700_000_000L
        val mixedPublicData = linkedMapOf<String, VariantDictionary.VariantValue>(
            "KeePassXC.Version" to VariantDictionary.VariantValue.Str("2.7.9"),
            "Flag.Enabled" to VariantDictionary.VariantValue.Bool(true),
            "Count.U32" to VariantDictionary.VariantValue.UInt32(42u),
            "Count.U64" to VariantDictionary.VariantValue.UInt64(9_000_000_000UL),
            "Offset.I32" to VariantDictionary.VariantValue.Int32(-7),
            "Offset.I64" to VariantDictionary.VariantValue.Int64(-9_000_000_000L),
            "Raw.Blob" to VariantDictionary.VariantValue.Bytes(byteArrayOf(0x0A, 0x0B, 0x0C))
        )
        val root = VaultGroup(uuid = VaultUuid.random(), name = "Root", times = VaultTimes.now(now))
        val source = Vault(
            meta = VaultMeta(databaseName = "Interop Vault"),
            rootGroup = root,
            publicCustomDataValues = mixedPublicData
        )
        val creds = VaultCredentials(masterPassword = SecretChars.wrapCopy("test-pass-123".toCharArray()))
        val fastOpts = KdbxWriteOptions(
            kdfParams = Argon2Params(Argon2Variant.ARGON2_ID, memoryKiB = 64, iterations = 1, parallelism = 1)
        )

        try {
            val mutated = VaultMutator.addEntry(
                vault = source,
                entry = VaultEntry(
                    uuid = VaultUuid.random(),
                    times = VaultTimes.now(now),
                    title = "Entry1",
                    password = SecretChars.wrapCopy("p@ss".toCharArray())
                ),
                nowEpochSeconds = now
            )
            mutated.use { v ->
                val bytes = codec.write(v, creds, fastOpts)
                codec.read(bytes, creds).use { restored ->
                    assertEquals(mixedPublicData, restored.publicCustomDataValues)
                    assertContentEquals(byteArrayOf(0x0A, 0x0B, 0x0C), restored.publicCustomData["Raw.Blob"])
                }
            }
        } finally {
            source.close()
            creds.close()
        }
    }

    @Test
    fun nestedRecycleBinSubgroupsAreDetectedAndPurgedWithTombstones() {
        val now = 1_700_000_000L
        val rootUuid = VaultUuid.random()
        val binUuid = VaultUuid.random()
        val deletedSubfolderUuid = VaultUuid.random()
        val activeEntryUuid = VaultUuid.random()
        val nestedDeletedEntryUuid = VaultUuid.random()

        val activeEntry = VaultEntry(
            uuid = activeEntryUuid,
            times = VaultTimes.now(now),
            title = "Active",
            password = SecretChars.wrapCopy("active-pass".toCharArray())
        )
        val nestedDeletedEntry = VaultEntry(
            uuid = nestedDeletedEntryUuid,
            times = VaultTimes.now(now),
            title = "Deleted Inside Folder",
            password = SecretChars.wrapCopy("deleted-pass".toCharArray())
        )
        val deletedSubfolder = VaultGroup(
            uuid = deletedSubfolderUuid,
            name = "Old Work Folder",
            entries = listOf(nestedDeletedEntry),
            times = VaultTimes.now(now)
        )
        val recycleBin = VaultGroup(
            uuid = binUuid,
            name = "Recycle Bin",
            iconId = VaultGroup.RECYCLE_BIN_ICON_ID,
            groups = listOf(deletedSubfolder),
            times = VaultTimes.now(now)
        )
        val root = VaultGroup(
            uuid = rootUuid,
            name = "Root",
            groups = listOf(recycleBin),
            entries = listOf(activeEntry),
            times = VaultTimes.now(now)
        )

        Vault(
            meta = VaultMeta(databaseName = "Trash Test", recycleBinEnabled = true, recycleBinUuid = binUuid),
            rootGroup = root
        ).use { vault ->
            assertTrue(vault.isGroupInRecycleBin(binUuid))
            assertTrue(vault.isGroupInRecycleBin(deletedSubfolderUuid))
            assertFalse(vault.isGroupInRecycleBin(rootUuid))

            val (emptied, purgedCount) = VaultMutator.emptyRecycleBin(vault, nowEpochSeconds = now + 100L)
            emptied.use { after ->
                assertEquals(1, purgedCount)
                assertEquals(1, after.rootGroup.allEntriesWithParent().size)
                assertEquals(activeEntryUuid, after.rootGroup.allEntriesWithParent().single().second.uuid)
                val binAfter = after.rootGroup.findGroup(binUuid)!!
                assertTrue(binAfter.entries.isEmpty())
                assertTrue(binAfter.groups.isEmpty())

                val tombstoneIds = after.deletedObjects.map { it.uuid }.toSet()
                assertTrue(nestedDeletedEntryUuid in tombstoneIds)
                assertTrue(deletedSubfolderUuid in tombstoneIds)
            }
        }
    }
}
