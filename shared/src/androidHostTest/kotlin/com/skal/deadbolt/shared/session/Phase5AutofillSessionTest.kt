package com.skal.deadbolt.shared.session

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.vault.model.EntryCategory
import com.skal.deadbolt.core.vault.model.VaultUuid
import kotlin.test.Test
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
class Phase5AutofillSessionTest {

    private val certAlpha = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
    private val certRogue = "99:88:77:66:55:44:33:22:11:00:FF:EE:DD:CC:BB:AA:99:88:77:66:55:44:33:22:11:00:FF:EE:DD:CC:BB:AA"

    @Test
    fun savePinQueryAndFillWithTotpAutoCopyAndWipePersistsAcrossLockUnlock() = runTest {
        val appScope = CoroutineScope(SupervisorJob() + StandardTestDispatcher(testScheduler))
        try {
            val harness = buildTestHarness(appScope)
            val manager = harness.container.sessionManager
            val masterPw = "phase5-autofill-master-passphrase".toCharArray()

            assertTrue(
                manager.createVault(
                    vaultName = "Autofill Vault",
                    masterPassword = SecretChars.wrapCopy(masterPw)
                ).isSuccess
            )

            // 1. Save from Autofill with pinned Android cert
            val savedPw = SecretChars.wrapCopy("S3cur3-Aut0f1ll-Pass!".toCharArray())
            val savedUuidHex = manager.saveEntryFromAutofill(
                title = "Bank App",
                username = "alice@bank.example",
                password = savedPw,
                url = "https://bank.example.com",
                androidPackageName = "com.example.bank",
                androidCertSha256 = certAlpha
            ).getOrThrow()
            assertTrue(savedPw.isDestroyed)

            // 2. Create another entry with TOTP & domain, initially unpinned
            val webEntryUuid = manager.createEntry(
                EntryDraft(
                    title = "GitHost",
                    username = "octo",
                    password = SecretChars.wrapCopy("G1t-T0ken-Secret#42".toCharArray()),
                    url = "https://git.example.org/login",
                    otpUri = SecretChars.wrapCopy("otpauth://totp/GitHost:octo?secret=JBSWY3DPEHPK3PXP&issuer=GitHost".toCharArray()),
                    category = EntryCategory.LOGIN
                )
            ).getOrThrow()

            // 3. Query matching pinned package -> VERIFIED_PINNED
            val bankOk = manager.queryAutofillCandidates(
                packageName = "com.example.bank",
                packageCertSha256 = certAlpha.replace(":", "").lowercase(),
                webDomain = null
            ).getOrThrow()
            assertFalse(bankOk.hasBlockedSignatureMismatch)
            assertEquals(1, bankOk.candidates.size)
            assertEquals(savedUuidHex, bankOk.candidates[0].entryUuidHex)
            assertEquals(AutofillCertStatus.VERIFIED_PINNED, bankOk.candidates[0].certStatus)

            // 4. Query with spoofed cert -> MISMATCH_BLOCKED
            val bankSpoofed = manager.queryAutofillCandidates(
                packageName = "com.example.bank",
                packageCertSha256 = certRogue,
                webDomain = "https://bank.example.com"
            ).getOrThrow()
            assertTrue(bankSpoofed.hasBlockedSignatureMismatch)
            assertTrue(bankSpoofed.candidates.isEmpty())
            assertEquals(1, bankSpoofed.blockedCandidates.size)
            assertEquals(AutofillCertStatus.MISMATCH_BLOCKED, bankSpoofed.blockedCandidates[0].certStatus)

            // 5. Read fill payload for GitHost -> auto-copies TOTP & wipes SecretChars on close()
            val payload = manager.readAutofillFillPayload(
                entryUuidHex = webEntryUuid.toHyphenatedString(),
                autoCopyTotp = true
            ).getOrThrow()
            assertTrue(payload.totpCopiedToClipboard)
            assertEquals("octo", payload.username)
            assertEquals("G1t-T0ken-Secret#42", payload.password.useChars { it.concatToString() })
            assertNotNull(harness.clipboard.lastSensitiveChars)
            assertEquals(6, harness.clipboard.lastSensitiveChars!!.size)
            assertTrue(harness.clipboard.lastSensitiveLabel?.contains("2FA") == true)
            payload.close()
            assertTrue(payload.password.isDestroyed)

            // 6. Pin an Android package onto GitHost, then lock & unlock to verify KDBX persistence
            assertTrue(
                manager.pinAndroidAppBinding(
                    entryUuidHex = webEntryUuid.toHyphenatedString(),
                    packageName = "org.example.gitclient",
                    certSha256Fingerprint = certAlpha
                ).isSuccess
            )

            manager.lockNow()
            assertTrue(
                manager.queryAutofillCandidates("com.example.bank", certAlpha, null).isFailure
            )

            assertEquals(
                UnlockOutcome.Success,
                manager.unlockWithCredentials(
                    masterPassword = SecretChars.wrapCopy(masterPw),
                    secretKey128 = null,
                    keyFileBytes = null
                )
            )

            val afterReopen = manager.queryAutofillCandidates(
                packageName = "org.example.gitclient",
                packageCertSha256 = certAlpha,
                webDomain = null
            ).getOrThrow()
            assertFalse(afterReopen.hasBlockedSignatureMismatch)
            assertEquals(1, afterReopen.candidates.size)
            assertEquals("GitHost", afterReopen.candidates[0].title)
            assertEquals(AutofillCertStatus.VERIFIED_PINNED, afterReopen.candidates[0].certStatus)

            // 7. Moving entry to Recycle Bin excludes it from autofill and blocks readAutofillFillPayload
            assertTrue(manager.moveEntryToRecycleBin(VaultUuid.fromHex(savedUuidHex)).isSuccess)
            val afterTrash = manager.queryAutofillCandidates(
                packageName = "com.example.bank",
                packageCertSha256 = certAlpha,
                webDomain = "https://bank.example.com"
            ).getOrThrow()
            assertTrue(afterTrash.candidates.isEmpty())
            assertTrue(afterTrash.blockedCandidates.isEmpty())
            assertTrue(manager.readAutofillFillPayload(savedUuidHex).isFailure)
        } finally {
            appScope.cancel()
        }
    }
}
