package com.skal.deadbolt.shared.session

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.vault.model.EntryCategory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest

@OptIn(ExperimentalCoroutinesApi::class)
class VaultCrudAndSearchTest {

    @Test
    fun createSearchReadSecretsUpdateHistoryRestoreAndRecycleBinLifecycle() = runTest {
        val appScope = CoroutineScope(SupervisorJob() + StandardTestDispatcher(testScheduler))
        try {
            val harness = buildTestHarness(appScope)
            val manager = harness.container.sessionManager

            assertTrue(
                manager.createVault(
                    vaultName = "Personal",
                    masterPassword = SecretChars.wrapCopy("alpha-bravo-charlie-delta-echo-foxtrot".toCharArray())
                ).isSuccess
            )

            // 1. Create Login entry with protected custom field & TOTP
            val draft1 = EntryDraft(
                title = "GitHub",
                username = "dev@deadbolt.local",
                password = SecretChars.wrapCopy("V1-Str0ng!Pass#99".toCharArray()),
                url = "https://github.com",
                notes = "Primary code host",
                otpUri = SecretChars.wrapCopy("otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP".toCharArray()),
                category = EntryCategory.LOGIN,
                tags = listOf("work", "git"),
                customFields = listOf(
                    CustomFieldDraft.Plain("Org", "Skal"),
                    CustomFieldDraft.Protected("RecoveryPIN", SecretChars.wrapCopy("904821".toCharArray()))
                )
            )
            val createdId = manager.createEntry(draft1).getOrThrow()
            // Draft SecretChars MUST be zeroed immediately by createEntry
            assertTrue(draft1.password.isDestroyed)
            assertTrue(draft1.otpUri!!.isDestroyed)

            // 2. Verify StateFlow summary NEVER contains raw password or protected custom field plaintext
            val stateStr = manager.state.value.toString()
            assertFalse(stateStr.contains("V1-Str0ng!Pass#99"))
            assertFalse(stateStr.contains("904821"))
            assertFalse(stateStr.contains("JBSWY3DPEHPK3PXP"))

            // 3. Add a Card entry and verify search + category filtering
            val cardId = manager.createEntry(
                EntryDraft(
                    title = "Travel Visa",
                    username = "4242",
                    password = SecretChars.wrapCopy("7319".toCharArray()),
                    category = EntryCategory.CARD,
                    tags = listOf("finance")
                )
            ).getOrThrow()

            assertEquals(2, manager.searchActiveEntries("", VaultFilterChip.ALL).size)
            assertEquals(1, manager.searchActiveEntries("", VaultFilterChip.LOGINS).size)
            assertEquals(1, manager.searchActiveEntries("", VaultFilterChip.CARDS).size)
            assertEquals(listOf(createdId), manager.searchActiveEntries("git", VaultFilterChip.ALL).map { it.uuid })
            assertEquals(listOf(cardId), manager.searchActiveEntries("finance", VaultFilterChip.ALL).map { it.uuid })

            // 4. Scoped readEntrySecrets & one-tap copy helpers
            val bundle1 = assertNotNull(manager.readEntrySecrets(createdId))
            bundle1.use { b ->
                assertEquals("V1-Str0ng!Pass#99", b.password.useChars { it.concatToString() })
                assertEquals("904821", b.protectedCustomFields["RecoveryPIN"]?.useChars { it.concatToString() })
            }
            assertTrue(bundle1.password.isDestroyed)
            assertTrue(bundle1.protectedCustomFields.values.all { it.isDestroyed })

            assertTrue(manager.copyEntryPassword(createdId))
            assertEquals("V1-Str0ng!Pass#99", harness.clipboard.lastSensitiveChars?.concatToString())
            assertTrue(manager.copyProtectedCustomField(createdId, "RecoveryPIN"))
            assertEquals("904821", harness.clipboard.lastSensitiveChars?.concatToString())

            // 5. Update entry -> archives V1 into history
            harness.clock.advanceBy(120)
            val draft2 = EntryDraft(
                title = "GitHub Enterprise",
                username = "dev@deadbolt.local",
                password = SecretChars.wrapCopy("V2-R0tated!Pass#42".toCharArray()),
                url = "https://github.com",
                category = EntryCategory.LOGIN,
                tags = listOf("work")
            )
            assertTrue(manager.updateEntry(createdId, draft2).isSuccess)
            assertTrue(draft2.password.isDestroyed)

            val detailAfterUpdate = assertNotNull(manager.readEntryDetail(createdId))
            assertEquals("GitHub Enterprise", detailAfterUpdate.title)
            assertEquals(1, detailAfterUpdate.history.size)
            assertEquals("GitHub", detailAfterUpdate.history[0].title)

            assertTrue(manager.copyHistoryPassword(createdId, 0))
            assertEquals("V1-Str0ng!Pass#99", harness.clipboard.lastSensitiveChars?.concatToString())

            // 6. Restore historical version 0 -> promotes V1 and archives V2
            harness.clock.advanceBy(60)
            assertTrue(manager.restoreHistoryVersion(createdId, 0).isSuccess)
            val detailAfterRestore = assertNotNull(manager.readEntryDetail(createdId))
            assertEquals("GitHub", detailAfterRestore.title)
            assertEquals(2, detailAfterRestore.history.size)
            manager.readEntrySecrets(createdId)!!.use { b ->
                assertEquals("V1-Str0ng!Pass#99", b.password.useChars { it.concatToString() })
            }

            // 7. Recycle Bin move, restore, re-move, and emptyRecycleBin
            assertTrue(manager.moveEntryToRecycleBin(cardId).isSuccess)
            assertEquals(1, manager.searchActiveEntries("", VaultFilterChip.ALL).size)
            assertEquals(1, manager.searchActiveEntries("", VaultFilterChip.RECYCLE_BIN).size)

            assertTrue(manager.restoreEntryFromRecycleBin(cardId).isSuccess)
            assertEquals(2, manager.searchActiveEntries("", VaultFilterChip.ALL).size)
            assertEquals(0, manager.searchActiveEntries("", VaultFilterChip.RECYCLE_BIN).size)

            assertTrue(manager.moveEntryToRecycleBin(cardId).isSuccess)
            val purgedCount = manager.emptyRecycleBin().getOrThrow()
            assertEquals(1, purgedCount)
            assertNull(manager.readEntryDetail(cardId))
            assertEquals(0, manager.searchActiveEntries("", VaultFilterChip.RECYCLE_BIN).size)

            // No-op emptyRecycleBin when bin is already empty must NOT re-encrypt or bump revision
            val revBeforeNoOp = assertIs<VaultSessionState.Unlocked>(manager.state.value).vaultRevision
            val changesBeforeNoOp = assertIs<VaultSessionState.Unlocked>(manager.state.value).backupState.changesSinceLastExport
            assertEquals(0, manager.emptyRecycleBin().getOrThrow())
            val stateAfterNoOp = assertIs<VaultSessionState.Unlocked>(manager.state.value)
            assertEquals(revBeforeNoOp, stateAfterNoOp.vaultRevision)
            assertEquals(changesBeforeNoOp, stateAfterNoOp.backupState.changesSinceLastExport)

            // Passkey category filter chip
            val passkeyId = manager.createEntry(
                EntryDraft(
                    title = "Hardware Passkey",
                    username = "alice@example.com",
                    password = SecretChars.wrapCopy("passkey-placeholder".toCharArray()),
                    category = EntryCategory.PASSKEY
                )
            ).getOrThrow()
            assertEquals(listOf(passkeyId), manager.searchActiveEntries("", VaultFilterChip.PASSKEYS).map { it.uuid })

            val finalState = assertIs<VaultSessionState.Unlocked>(manager.state.value)
            assertEquals(2, finalState.vaultSnapshot.entryCount)
            assertTrue(finalState.vaultRevision > revBeforeNoOp)
        } finally {
            appScope.cancel()
        }
    }
}
