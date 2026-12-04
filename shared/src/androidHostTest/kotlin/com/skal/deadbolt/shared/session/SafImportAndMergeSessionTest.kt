package com.skal.deadbolt.shared.session

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.platform.storage.DocumentExportResult
import com.skal.deadbolt.core.platform.storage.DocumentImportResult
import com.skal.deadbolt.core.vault.merge.ConflictResolution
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
class SafImportAndMergeSessionTest {

    @Test
    fun safImportDiffConflictMergeAndWipeOnCancelOrLock() = runTest {
        val appScope = CoroutineScope(SupervisorJob() + StandardTestDispatcher(testScheduler))
        try {
            val masterPw = "cedar-summit-velvet-compass-orbit-prism"

            // Build Device A vault & export a baseline backup
            val harnessA = buildTestHarness(appScope)
            val managerA = harnessA.container.sessionManager
            assertTrue(
                managerA.createVault("Main Vault", SecretChars.wrapCopy(masterPw.toCharArray())).isSuccess
            )
            val sharedEntryId = managerA.createEntry(
                EntryDraft(
                    title = "Shared Bank",
                    username = "userA",
                    password = SecretChars.wrapCopy("BankPass-V1!".toCharArray()),
                    category = EntryCategory.LOGIN
                )
            ).getOrThrow()

            val exportBase = managerA.exportBackupViaSaf()
            assertIs<DocumentExportResult.Success>(exportBase)
            assertTrue(harnessA.documents.wasExemptDuringLastCall)
            val baselineBytes = assertNotNull(harnessA.documents.lastExportedBytes)

            // Clone baseline onto Device B, edit shared entry AND add a remote-only entry
            val harnessB = buildTestHarness(appScope, clock = MutableEpochClock(1_750_000_500L))
            val managerB = harnessB.container.sessionManager
            harnessB.documents.nextImportResult = DocumentImportResult.Success("baseline.kdbx", baselineBytes.copyOf())
            assertTrue(managerB.importInitialVaultViaSaf().isSuccess)
            assertIs<UnlockOutcome.Success>(
                managerB.unlockWithCredentials(SecretChars.wrapCopy(masterPw.toCharArray()))
            )
            assertTrue(
                managerB.updateEntry(
                    sharedEntryId,
                    EntryDraft(
                        title = "Shared Bank (Remote)",
                        username = "userB",
                        password = SecretChars.wrapCopy("BankPass-Remote-Newer!".toCharArray())
                    )
                ).isSuccess
            )
            val remoteOnlyId = managerB.createEntry(
                EntryDraft(
                    title = "Remote VPN",
                    username = "vpn_user",
                    password = SecretChars.wrapCopy("VpnSecret#99".toCharArray())
                )
            ).getOrThrow()
            assertIs<DocumentExportResult.Success>(managerB.exportBackupViaSaf())
            val remoteBackupBytes = assertNotNull(harnessB.documents.lastExportedBytes)

            // Divergently edit shared entry on Device A (older timestamp than Device B -> creates conflict)
            harnessA.clock.advanceBy(100)
            assertTrue(
                managerA.updateEntry(
                    sharedEntryId,
                    EntryDraft(
                        title = "Shared Bank (Local)",
                        username = "userA",
                        password = SecretChars.wrapCopy("BankPass-Local-Older!".toCharArray())
                    )
                ).isSuccess
            )

            // 1. Pick backup via SAF -> enters AwaitingCredentials under system dialog exemption
            harnessA.documents.nextImportResult = DocumentImportResult.Success("device-b.kdbx", remoteBackupBytes.copyOf())
            assertTrue(managerA.pickBackupForImportViaSaf().isSuccess)
            assertTrue(harnessA.documents.wasExemptDuringLastCall)
            val awaiting = assertIs<VaultSessionState.Unlocked>(managerA.state.value).pendingImport
            assertIs<PendingImportUiState.AwaitingCredentials>(awaiting)
            assertTrue(managerA.hasPendingImportSecrets())

            // 2. Wrong credentials return WrongCredentials without wiping pending raw bytes
            val wrongRes = managerA.previewPendingBackupCredentials(
                masterPassword = SecretChars.wrapCopy("wrong-password".toCharArray())
            )
            assertIs<ImportPreviewResult.WrongCredentials>(wrongRes)

            // 3. Cancel wipes pending import secrets immediately
            managerA.cancelPendingImport()
            assertFalse(managerA.hasPendingImportSecrets())
            assertNull(assertIs<VaultSessionState.Unlocked>(managerA.state.value).pendingImport)

            // 4. Re-pick, unlock with valid credentials -> ReadyToMerge with 1 added + 1 conflict
            harnessA.documents.nextImportResult = DocumentImportResult.Success("device-b.kdbx", remoteBackupBytes.copyOf())
            assertTrue(managerA.pickBackupForImportViaSaf().isSuccess)
            val preview = managerA.previewPendingBackupCredentials(
                masterPassword = SecretChars.wrapCopy(masterPw.toCharArray())
            )
            val ready = assertIs<ImportPreviewResult.Ready>(preview)
            assertEquals(1, ready.summary.addedEntries.size)
            assertEquals(1, ready.summary.conflicts.size)
            assertEquals(sharedEntryId, ready.summary.conflicts.first().uuid)

            // Verify pending import summary NEVER exposes remote plaintext secrets
            assertFalse(managerA.state.value.toString().contains("BankPass-Remote-Newer!"))
            assertFalse(managerA.state.value.toString().contains("VpnSecret#99"))

            // 5. Failed applyPendingMerge preserves pendingImport so UI dialog displays mergeError;
            //    retrying once storage recovers succeeds and wipes pendingImport
            harnessA.storage.getVaultByteStore().failNextWrite = true
            val failedMerge = managerA.applyPendingMerge(
                resolutions = mapOf(sharedEntryId to ConflictResolution.KEEP_NEWER_ARCHIVE_OLDER)
            )
            assertTrue(failedMerge.isFailure)
            assertTrue(managerA.hasPendingImportSecrets())
            assertIs<PendingImportUiState.ReadyToMerge>(
                assertIs<VaultSessionState.Unlocked>(managerA.state.value).pendingImport
            )

            // 6. Apply merge resolving conflict with KEEP_NEWER_ARCHIVE_OLDER
            val mergeSummary = managerA.applyPendingMerge(
                resolutions = mapOf(sharedEntryId to ConflictResolution.KEEP_NEWER_ARCHIVE_OLDER)
            ).getOrThrow()
            assertEquals(1, mergeSummary.addedCount)
            assertEquals(1, mergeSummary.resolvedConflictsCount)
            assertFalse(managerA.hasPendingImportSecrets())
            assertNull(assertIs<VaultSessionState.Unlocked>(managerA.state.value).pendingImport)

            // Remote-only entry now exists locally, and newer remote edit won while local was archived
            assertNotNull(managerA.readEntryDetail(remoteOnlyId))
            val mergedBank = assertNotNull(managerA.readEntryDetail(sharedEntryId))
            assertEquals("Shared Bank (Remote)", mergedBank.title)
            assertTrue(mergedBank.history.size >= 2)

            // 6. Verify lockNow() wipes any active pending import secrets
            harnessA.documents.nextImportResult = DocumentImportResult.Success("device-b.kdbx", remoteBackupBytes.copyOf())
            assertTrue(managerA.pickBackupForImportViaSaf().isSuccess)
            assertTrue(managerA.hasPendingImportSecrets())
            managerA.lockNow()
            assertFalse(managerA.hasPendingImportSecrets())
            assertFalse(managerA.hasLiveSecretsInMemory())
        } finally {
            appScope.cancel()
        }
    }
}
