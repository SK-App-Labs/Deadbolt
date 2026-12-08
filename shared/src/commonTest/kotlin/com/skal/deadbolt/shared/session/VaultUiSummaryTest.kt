package com.skal.deadbolt.shared.session

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.vault.model.EntryCategory
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultEntry
import com.skal.deadbolt.core.vault.model.VaultTimes
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.ops.VaultMutator
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse

class VaultUiSummaryTest {

    @Test
    fun vaultUiSummaryExcludesSecretsAndCountsRecycleBinSeparately() {
        val empty = Vault.createEmpty(databaseName = "Audit Vault", nowEpochSeconds = 1_700_000_000L)
        val e1 = VaultEntry(
            uuid = VaultUuid.random(),
            times = VaultTimes.now(1_700_000_010L),
            title = "Bank",
            username = "alice",
            password = SecretChars.adopt("UltraSecretPassword!123".toCharArray()),
            category = EntryCategory.LOGIN
        )
        val e2 = VaultEntry(
            uuid = VaultUuid.random(),
            times = VaultTimes.now(1_700_000_020L),
            title = "Old Account",
            username = "old",
            password = SecretChars.adopt("DeleteMe#456".toCharArray()),
            category = EntryCategory.LOGIN
        )

        var withOne: Vault? = null
        var withTwo: Vault? = null
        var withTrash: Vault? = null
        try {
            withOne = VaultMutator.addEntry(empty, e1, nowEpochSeconds = 1_700_000_010L)
            withTwo = VaultMutator.addEntry(withOne, e2, nowEpochSeconds = 1_700_000_020L)
            withTrash = VaultMutator.moveToRecycleBin(withTwo, e2.uuid, nowEpochSeconds = 1_700_000_030L)

            val summary = VaultUiSummary.fromVault(withTrash)
            assertEquals("Audit Vault", summary.databaseName)
            assertEquals(1, summary.entryCount)
            assertEquals(1, summary.recycleBinCount)
            assertEquals("Bank", summary.entries.first { !it.inRecycleBin }.title)

            val rendered = summary.toString()
            assertFalse(rendered.contains("UltraSecretPassword"))
            assertFalse(rendered.contains("DeleteMe"))
        } finally {
            e1.close()
            e2.close()
            withTrash?.close()
            withTwo?.close()
            withOne?.close()
            empty.close()
        }
    }

    @Test
    fun vaultUiSummaryMarksEntriesInsideRecycleBinSubgroupsAsInRecycleBin() {
        val now = 1_700_000_000L
        val binUuid = VaultUuid.random()
        val subUuid = VaultUuid.random()
        val nestedEntry = VaultEntry(
            uuid = VaultUuid.random(),
            times = VaultTimes.now(now),
            title = "Archived In Subfolder",
            password = SecretChars.wrapCopy("secret".toCharArray())
        )
        val binGroup = com.skal.deadbolt.core.vault.model.VaultGroup(
            uuid = binUuid,
            name = "Recycle Bin",
            groups = listOf(
                com.skal.deadbolt.core.vault.model.VaultGroup(
                    uuid = subUuid,
                    name = "Deleted Folder",
                    entries = listOf(nestedEntry),
                    times = VaultTimes.now(now)
                )
            ),
            times = VaultTimes.now(now)
        )
        val root = com.skal.deadbolt.core.vault.model.VaultGroup(
            uuid = VaultUuid.random(),
            name = "Root",
            groups = listOf(binGroup),
            times = VaultTimes.now(now)
        )
        Vault(
            meta = com.skal.deadbolt.core.vault.model.VaultMeta(recycleBinEnabled = true, recycleBinUuid = binUuid),
            rootGroup = root
        ).use { vault ->
            val summary = VaultUiSummary.fromVault(vault)
            assertEquals(0, summary.entryCount)
            assertEquals(1, summary.recycleBinCount)
            assertEquals(true, summary.entries.single().inRecycleBin)
        }
    }
}
