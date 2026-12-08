package com.skal.deadbolt.shared.session

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.platform.storage.AttachmentImportResult
import com.skal.deadbolt.core.platform.storage.DocumentExportResult
import com.skal.deadbolt.core.vault.model.EntryCategory
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest

@OptIn(ExperimentalCoroutinesApi::class)
class Phase3FolderAndAttachmentSessionTest {

    @Test
    fun folderCrudEntryFilteringAndAttachmentsStayZeroSecretInStateFlow() = runTest {
        val appScope = CoroutineScope(SupervisorJob() + StandardTestDispatcher(testScheduler))
        val attachmentPayload = "BEGIN-SECRET-CERTIFICATE-DATA-12345".encodeToByteArray()
        try {
            val harness = buildTestHarness(appScope)
            val manager = harness.container.sessionManager
            val passwordChars = "alpha-bravo-charlie-delta-echo-foxtrot".toCharArray()

            assertTrue(
                manager.createVault(
                    vaultName = "Folder Vault",
                    masterPassword = SecretChars.wrapCopy(passwordChars)
                ).isSuccess
            )

            // Create top-level folder and nested subfolder
            val workUuid = manager.createGroup("Work").getOrThrow()
            val cloudUuid = manager.createGroup("Cloud", parentGroupUuid = workUuid).getOrThrow()
            val financeUuid = manager.createGroup("Finance").getOrThrow()

            // Create entries in Cloud and Finance
            val cloudEntryId = manager.createEntry(
                EntryDraft(
                    title = "AWS Prod",
                    username = "devops",
                    password = SecretChars.wrapCopy("Aws#Secret!99".toCharArray()),
                    category = EntryCategory.LOGIN,
                    targetGroupUuid = cloudUuid
                )
            ).getOrThrow()

            val financeEntryId = manager.createEntry(
                EntryDraft(
                    title = "Bank Login",
                    username = "alice",
                    password = SecretChars.wrapCopy("Bank#Secret!88".toCharArray()),
                    category = EntryCategory.LOGIN,
                    targetGroupUuid = financeUuid
                )
            ).getOrThrow()

            val unlocked = manager.state.value as VaultSessionState.Unlocked
            val summary = unlocked.vaultSnapshot
            assertTrue(summary.groups.any { it.uuid == workUuid && it.totalActiveEntryCount == 1 })
            assertTrue(summary.groups.any { it.uuid == cloudUuid && it.pathLabel == "Work / Cloud" })

            // Folder filtering includes descendant subfolders by default, or restricts when includeSubfolders = false
            assertEquals(
                listOf(cloudEntryId),
                summary.filterEntries("", VaultFilterChip.ALL, selectedGroupUuid = workUuid, includeSubfolders = true)
                    .map { it.uuid }
            )
            assertTrue(
                summary.filterEntries("", VaultFilterChip.ALL, selectedGroupUuid = workUuid, includeSubfolders = false)
                    .isEmpty()
            )
            assertEquals(
                listOf(financeEntryId),
                summary.filterEntries("", VaultFilterChip.ALL, selectedGroupUuid = financeUuid)
                    .map { it.uuid }
            )

            // Cycle move must fail cleanly
            assertTrue(manager.moveGroup(workUuid, cloudUuid).isFailure)

            // Move Finance entry into Work via moveEntryToGroup and rename Cloud
            assertTrue(manager.renameGroup(cloudUuid, "Infrastructure").isSuccess)
            assertTrue(manager.moveEntryToGroup(financeEntryId, workUuid).isSuccess)
            val detail = assertNotNull(manager.readEntryDetail(cloudEntryId))
            assertEquals(cloudUuid, detail.groupUuid)
            assertEquals("Work / Infrastructure", detail.groupPath)

            // Attach binary file via picker with AutoLock system dialog exemption
            harness.documents.nextAttachmentImportResult = AttachmentImportResult.Success(
                displayName = "root-ca.pem",
                bytes = SecretBytes.wrapCopy(attachmentPayload)
            )
            val attachedName = manager.attachFileToEntryViaPicker(cloudEntryId).getOrThrow()
            assertEquals("root-ca.pem", attachedName)
            assertTrue(harness.documents.wasExemptDuringLastCall)

            // EntryDetailMetadata & StateFlow carry metadata only — NEVER raw attachment bytes
            val detailAfterAttach = assertNotNull(manager.readEntryDetail(cloudEntryId))
            assertEquals(1, detailAfterAttach.attachments.size)
            assertEquals("root-ca.pem", detailAfterAttach.attachments.single().fileName)
            assertEquals(attachmentPayload.size.toLong(), detailAfterAttach.attachments.single().sizeBytes)

            val stateDump = manager.state.value.toString()
            assertFalse(stateDump.contains("BEGIN-SECRET-CERTIFICATE-DATA"))

            // Export attachment via picker and verify byte parity + exemption
            val exportRes = manager.exportEntryAttachmentViaPicker(cloudEntryId, "root-ca.pem")
            assertTrue(exportRes is DocumentExportResult.Success)
            assertTrue(harness.documents.wasExemptDuringLastCall)
            assertEquals("root-ca.pem", harness.documents.lastExportedAttachmentName)
            assertContentEquals(attachmentPayload, harness.documents.lastExportedAttachmentBytes)

            // Lock, wipe RAM, unlock again and confirm persistence
            manager.lockNow()
            assertFalse(manager.hasLiveSecretsInMemory())
            assertEquals(
                UnlockOutcome.Success,
                manager.unlockWithCredentials(SecretChars.wrapCopy(passwordChars))
            )
            val reloadedDetail = assertNotNull(manager.readEntryDetail(cloudEntryId))
            assertEquals("Work / Infrastructure", reloadedDetail.groupPath)
            assertEquals(1, reloadedDetail.attachments.size)

            // Remove attachment and confirm removal persists
            assertTrue(manager.removeEntryAttachment(cloudEntryId, "root-ca.pem").isSuccess)
            assertTrue(assertNotNull(manager.readEntryDetail(cloudEntryId)).attachments.isEmpty())
            passwordChars.fill('\u0000')
        } finally {
            attachmentPayload.fill(0)
            appScope.cancel()
        }
    }
}
