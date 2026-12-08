package com.skal.deadbolt.shared.session

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.primitives.Argon2Params
import com.skal.deadbolt.core.crypto.primitives.Argon2Variant
import com.skal.deadbolt.core.platform.biometrics.BiometricResult
import com.skal.deadbolt.core.platform.storage.AttachmentImportResult
import com.skal.deadbolt.core.platform.storage.DocumentExportResult
import com.skal.deadbolt.core.vault.kdbx.KdbxCipher
import com.skal.deadbolt.core.vault.kdbx.KdbxCodec
import com.skal.deadbolt.core.vault.kdbx.KdbxCompression
import com.skal.deadbolt.core.vault.kdbx.KdbxWriteOptions
import com.skal.deadbolt.core.vault.kdbx.KeyFileParser
import com.skal.deadbolt.core.vault.kdbx.VaultCredentials
import com.skal.deadbolt.core.vault.migration.CsvImportFormat
import com.skal.deadbolt.core.vault.model.EntryCategory
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultEntry
import com.skal.deadbolt.core.vault.model.VaultTimes
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.ops.VaultMutator
import kotlin.coroutines.CoroutineContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest

@OptIn(ExperimentalCoroutinesApi::class)
class Phase4HealthKdfAndMigrationSessionTest {

    @Test
    fun offlineVaultHealthAuditDetectsWeakReusedStaleExpiredMissing2FaAndExcludesRecycleBin() = runTest {
        val appScope = CoroutineScope(SupervisorJob() + StandardTestDispatcher(testScheduler))
        try {
            val harness = buildTestHarness(appScope)
            val manager = harness.container.sessionManager
            val masterPw = "vault-health-master-passphrase-2026".toCharArray()

            assertTrue(
                manager.createVault(
                    vaultName = "Health Vault",
                    masterPassword = SecretChars.wrapCopy(masterPw)
                ).isSuccess
            )

            // 1. Weak + reused password + no 2FA (will also become stale after clock advance)
            val weakReused1 = manager.createEntry(
                EntryDraft(
                    title = "Old Forum",
                    username = "user1",
                    password = SecretChars.wrapCopy("password123".toCharArray()),
                    category = EntryCategory.LOGIN
                )
            ).getOrThrow()

            // 2. Strong-ish? Wait: duplicate of password123 (reused + weak + no 2FA)
            val weakReused2 = manager.createEntry(
                EntryDraft(
                    title = "Legacy Shop",
                    username = "user2",
                    password = SecretChars.wrapCopy("password123".toCharArray()),
                    category = EntryCategory.LOGIN
                )
            ).getOrThrow()

            // Advance clock by 400 days so entries 1 & 2 become stale (> 365 days)
            harness.clock.advanceBy(400L * 86_400L)

            // 3. Strong password + valid TOTP + NOT stale
            val strongWith2Fa = manager.createEntry(
                EntryDraft(
                    title = "Primary Email",
                    username = "alice@example.com",
                    password = SecretChars.wrapCopy("X9!mK#4vQ2@zL8*pR6^wN3".toCharArray()),
                    otpUri = SecretChars.wrapCopy("otpauth://totp/Email:alice?secret=JBSWY3DPEHPK3PXP&issuer=Email".toCharArray()),
                    category = EntryCategory.LOGIN
                )
            ).getOrThrow()

            // 4. Expired entry (set directly via mutateAndSave) + trashed weak entry (must be excluded)
            val expiredUuid = VaultUuid.random()
            val trashedWeakUuid = VaultUuid.random()
            assertTrue(
                manager.mutateAndSave { vault ->
                    val expiredEntry = VaultEntry(
                        uuid = expiredUuid,
                        times = VaultTimes(
                            creationTime = harness.clock.nowEpochSeconds - 10_000L,
                            lastModificationTime = harness.clock.nowEpochSeconds - 100L,
                            expiryTime = harness.clock.nowEpochSeconds - 10L,
                            expires = true
                        ),
                        title = "Temp Token",
                        username = "ci",
                        password = SecretChars.wrapCopy("Z8!kL9@mP2#qR4\$tW6%y".toCharArray()),
                        category = EntryCategory.LOGIN
                    )
                    val trashedEntry = VaultEntry(
                        uuid = trashedWeakUuid,
                        times = VaultTimes.now(harness.clock.nowEpochSeconds),
                        title = "Trashed Weak",
                        username = "old",
                        password = SecretChars.wrapCopy("123456".toCharArray()),
                        category = EntryCategory.LOGIN
                    )
                    val withExpired = VaultMutator.addEntry(vault, expiredEntry, nowEpochSeconds = harness.clock.nowEpochSeconds)
                    val withTrashed = VaultMutator.addEntry(withExpired, trashedEntry, nowEpochSeconds = harness.clock.nowEpochSeconds)
                    withExpired.close()
                    expiredEntry.close()
                    trashedEntry.close()
                    val finalVault = VaultMutator.moveToRecycleBin(withTrashed, trashedWeakUuid, nowEpochSeconds = harness.clock.nowEpochSeconds)
                    withTrashed.close()
                    finalVault
                }.isSuccess
            )

            val report = manager.runVaultHealthAudit().getOrThrow()
            assertEquals(4, report.totalActiveEntries)
            assertEquals(setOf(weakReused1, weakReused2), report.weakEntries.map { it.uuid }.toSet())
            assertEquals(1, report.reusedGroups.size)
            assertEquals(setOf(weakReused1, weakReused2), report.reusedGroups.single().entries.map { it.uuid }.toSet())
            assertEquals(setOf(weakReused1, weakReused2), report.staleEntries.map { it.uuid }.toSet())
            assertEquals(setOf(expiredUuid), report.expiredEntries.map { it.uuid }.toSet())
            assertEquals(setOf(weakReused1, weakReused2, expiredUuid), report.missingTwoFactorEntries.map { it.uuid }.toSet())
            assertFalse(report.weakEntries.any { it.uuid == trashedWeakUuid })
            assertFalse(report.weakEntries.any { it.uuid == strongWith2Fa })

            // Zero-secret report & StateFlow guarantee
            val reportDump = report.toString() + manager.state.value.toString()
            assertFalse(reportDump.contains("password123"))
            assertFalse(reportDump.contains("X9!mK#4vQ2"))
            assertFalse(reportDump.contains("JBSWY3DPEHPK3PXP"))

            masterPw.fill('\u0000')
        } finally {
            appScope.cancel()
        }
    }

    @Test
    fun kdfAndCipherParametersArePreservedAcrossUnlockAndUpdatedExplicitly() = runTest {
        val appScope = CoroutineScope(SupervisorJob() + StandardTestDispatcher(testScheduler))
        try {
            val harness = buildTestHarness(appScope)
            val manager = harness.container.sessionManager
            val masterPw = "preserve-kdf-cipher-test-password".toCharArray()

            // Write an external KDBX file directly with AES-256-CBC, NONE compression, and custom Argon2d params
            val customOptions = KdbxWriteOptions(
                cipher = KdbxCipher.AES_256_CBC,
                compression = KdbxCompression.NONE,
                kdfParams = Argon2Params(
                    variant = Argon2Variant.ARGON2_D,
                    memoryKiB = 128,
                    iterations = 2,
                    parallelism = 2
                )
            )
            val codec = KdbxCodec()
            val externalVault = Vault.createEmpty("External KeePassXC", nowEpochSeconds = harness.clock.nowEpochSeconds)
            val externalBytes = VaultCredentials(
                masterPassword = SecretChars.wrapCopy(masterPw)
            ).use { creds ->
                codec.write(externalVault, creds, customOptions)
            }
            externalVault.close()

            harness.storage.getVaultByteStore().writeAtomic(externalBytes) {}
            manager.initialize()

            assertEquals(
                UnlockOutcome.Success,
                manager.unlockWithCredentials(SecretChars.wrapCopy(masterPw))
            )

            // Unlock must preserve external cipher/compression/Argon2 params (no silent downgrade)
            val unlocked = manager.state.value as VaultSessionState.Unlocked
            assertEquals(customOptions, unlocked.writeOptions)
            assertEquals(customOptions, manager.currentWriteOptions)

            // Mutating an entry must save using the preserved customOptions
            manager.createEntry(
                EntryDraft(
                    title = "Preserved Entry",
                    username = "u",
                    password = SecretChars.wrapCopy("Strong#Pass!9876".toCharArray())
                )
            ).getOrThrow()
            val afterMutationMeta = codec.inspectHeader(harness.storage.getVaultByteStore().readAllBytes()!!)
            assertEquals(KdbxCipher.AES_256_CBC, afterMutationMeta.cipher)
            assertEquals(KdbxCompression.NONE, afterMutationMeta.compression)
            assertEquals(customOptions.kdfParams, afterMutationMeta.kdfParams)

            // Benchmark runs cleanly without exposing secrets
            val benchMs = manager.benchmarkKdfMillis(FAST_TEST_WRITE_OPTIONS.kdfParams).getOrThrow()
            assertTrue(benchMs >= 0L)

            // Explicitly update encryption options and verify persistence across lock + biometric unlock
            assertTrue(manager.enableBiometrics() is BiometricResult.Success)
            val updatedOptions = KdbxWriteOptions(
                cipher = KdbxCipher.CHACHA20,
                compression = KdbxCompression.GZIP,
                kdfParams = Argon2Params(
                    variant = Argon2Variant.ARGON2_ID,
                    memoryKiB = 256,
                    iterations = 2,
                    parallelism = 1
                )
            )
            assertTrue(manager.updateEncryptionOptions(updatedOptions).isSuccess)
            assertEquals(updatedOptions, (manager.state.value as VaultSessionState.Unlocked).writeOptions)

            manager.lockNow()
            assertEquals(UnlockOutcome.Success, manager.unlockWithBiometrics())
            assertEquals(updatedOptions, manager.currentWriteOptions)

            masterPw.fill('\u0000')
        } finally {
            appScope.cancel()
        }
    }

    @Test
    fun keyFileGenerationAndOfflineCsvImportPreserveZeroSecretStateFlowAndWipeOnCommitOrLock() = runTest {
        val appScope = CoroutineScope(SupervisorJob() + StandardTestDispatcher(testScheduler))
        try {
            val harness = buildTestHarness(appScope)
            val manager = harness.container.sessionManager
            val masterPw = "csv-and-keyfile-master-pass".toCharArray()

            assertTrue(
                manager.createVault(
                    vaultName = "Migration Vault",
                    masterPassword = SecretChars.wrapCopy(masterPw)
                ).isSuccess
            )

            // 1. Generate & export XML v2.0 .keyx file via picker with AutoLock exemption
            val keyExport = manager.generateAndExportKeyFileViaSaf("deadbolt-test.keyx")
            assertTrue(keyExport is DocumentExportResult.Success)
            assertTrue(harness.documents.wasExemptDuringLastCall)
            assertEquals("deadbolt-test.keyx", harness.documents.lastExportedAttachmentName)
            val exportedKeyBytes = assertNotNull(harness.documents.lastExportedAttachmentBytes)
            KeyFileParser.parseToKeyHash32(exportedKeyBytes).use { parsedHash ->
                assertEquals(32, parsedHash.size)
            }

            // 2. Pick CSV file via SAF (Chrome/Edge format)
            val csvPayload = """
                name,url,username,password,note
                GitHub,https://github.com,octocat,SuperSecretCsvPass!99,Dev account
                Gmail,https://mail.google.com,alice@gmail.com,MailSecretCsvPass#42,Personal mail
            """.trimIndent().encodeToByteArray()

            harness.documents.nextAttachmentImportResult = AttachmentImportResult.Success(
                displayName = "chrome-passwords.csv",
                bytes = SecretBytes.wrapCopy(csvPayload)
            )
            val preview = manager.pickCsvForImportViaSaf().getOrThrow()
            assertTrue(harness.documents.wasExemptDuringLastCall)
            assertEquals(CsvImportFormat.CHROME_EDGE, preview.detectedFormat)
            assertEquals(2, preview.entryCount)

            val unlockedDuringPreview = manager.state.value as VaultSessionState.Unlocked
            assertNotNull(unlockedDuringPreview.pendingCsvImport)
            assertTrue(manager.hasPendingImportSecrets())

            // StateFlow MUST NOT contain any raw CSV passwords
            val previewDump = manager.state.value.toString()
            assertFalse(previewDump.contains("SuperSecretCsvPass!99"))
            assertFalse(previewDump.contains("MailSecretCsvPass#42"))

            // Cancel wipes pending CSV batch immediately
            manager.cancelPendingCsvImport()
            assertNull((manager.state.value as VaultSessionState.Unlocked).pendingCsvImport)
            assertFalse(manager.hasPendingImportSecrets())

            // Re-pick Bitwarden CSV with folders and commit
            val bwCsv = """
                folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
                Work/Cloud,0,login,AWS Console,,,0,https://console.aws.amazon.com,devops,AwsCsvSecret!777,otpauth://totp/AWS:devops?secret=JBSWY3DPEHPK3PXP
            """.trimIndent().encodeToByteArray()
            harness.documents.nextAttachmentImportResult = AttachmentImportResult.Success(
                displayName = "bitwarden.csv",
                bytes = SecretBytes.wrapCopy(bwCsv)
            )
            val bwPreview = manager.pickCsvForImportViaSaf().getOrThrow()
            assertEquals(CsvImportFormat.BITWARDEN, bwPreview.detectedFormat)
            assertEquals(1, bwPreview.folderCount)

            val commitStats = manager.commitPendingCsvImport().getOrThrow()
            assertEquals(1, commitStats.importedCount)
            assertEquals(2, commitStats.createdFoldersCount) // Work, Cloud
            assertFalse(manager.hasPendingImportSecrets())
            assertNull((manager.state.value as VaultSessionState.Unlocked).pendingCsvImport)

            // Verify imported entry + folder + password + TOTP persist across lock/unlock
            manager.lockNow()
            assertFalse(manager.hasLiveSecretsInMemory())
            assertEquals(UnlockOutcome.Success, manager.unlockWithCredentials(SecretChars.wrapCopy(masterPw)))

            val awsEntry = manager.searchActiveEntries("AWS Console").single()
            val awsDetail = assertNotNull(manager.readEntryDetail(awsEntry.uuid))
            assertEquals("Work / Cloud", awsDetail.groupPath)
            assertTrue(awsDetail.hasOtp)
            manager.readEntrySecrets(awsEntry.uuid)!!.use { secrets ->
                assertEquals("AwsCsvSecret!777", secrets.password.useChars { it.concatToString() })
            }

            csvPayload.fill(0)
            bwCsv.fill(0)
            masterPw.fill('\u0000')
        } finally {
            appScope.cancel()
        }
    }

    @Test
    fun pickCsvForImportViaSafClosesSecretBytesWhenCancelledBeforeCryptoDispatcherRuns() = runTest {
        val deferredCryptoRunnables = mutableListOf<Runnable>()
        var pauseCryptoDispatch = false
        val controllableCryptoDispatcher = object : CoroutineDispatcher() {
            override fun dispatch(context: CoroutineContext, block: Runnable) {
                if (pauseCryptoDispatch) {
                    deferredCryptoRunnables.add(block)
                } else {
                    block.run()
                }
            }
        }

        val appScope = CoroutineScope(SupervisorJob() + StandardTestDispatcher(testScheduler))
        try {
            val harness = buildTestHarness(
                scope = appScope,
                cryptoDispatcher = controllableCryptoDispatcher
            )
            val manager = harness.container.sessionManager
            val masterPw = "p1-4-cancel-csv-master-pass".toCharArray()

            assertTrue(
                manager.createVault(
                    vaultName = "CSV Cancel Vault",
                    masterPassword = SecretChars.wrapCopy(masterPw)
                ).isSuccess
            )

            val csvBytes = "title,url,username,password\nSite,https://site.test,alice,CancelSecret!99\n".encodeToByteArray()
            val secretBytes = SecretBytes.wrapCopy(csvBytes)
            csvBytes.fill(0)
            harness.documents.nextAttachmentImportResult = AttachmentImportResult.Success(
                displayName = "cancel-test.csv",
                bytes = secretBytes
            )

            pauseCryptoDispatch = true
            val job = launch {
                manager.pickCsvForImportViaSaf()
            }
            // Run up to the point where pickCsvForImportViaSaf dispatches onto controllableCryptoDispatcher
            advanceUntilIdle()
            assertEquals(1, deferredCryptoRunnables.size)
            assertFalse(secretBytes.isDestroyed)

            // Cancel before cryptoDispatcher executes the queued block
            job.cancel()
            deferredCryptoRunnables.forEach { it.run() }
            advanceUntilIdle()

            assertTrue(job.isCancelled)
            assertTrue(secretBytes.isDestroyed)
            assertFalse(manager.hasPendingImportSecrets())
            masterPw.fill('\u0000')
        } finally {
            appScope.cancel()
        }
    }
}
