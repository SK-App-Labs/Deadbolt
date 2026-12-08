package com.skal.deadbolt.shared.session

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.vault.model.EntryCategory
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
class Phase1TotpAndRecycleBinSessionTest {

    @Test
    fun liveTotpGeneratesAndCopiesEphemeralCodeNeverRawSeed() = runTest {
        val appScope = CoroutineScope(SupervisorJob() + StandardTestDispatcher(testScheduler))
        try {
            val harness = buildTestHarness(appScope)
            val manager = harness.container.sessionManager

            assertTrue(
                manager.createVault(
                    vaultName = "TOTP Vault",
                    masterPassword = SecretChars.wrapCopy("alpha-bravo-charlie-delta-echo-foxtrot".toCharArray())
                ).isSuccess
            )

            // RFC 6238 SHA-1 seed "12345678901234567890" -> Base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
            val entryId = manager.createEntry(
                EntryDraft(
                    title = "GitHub 2FA",
                    username = "dev@deadbolt.local",
                    password = SecretChars.wrapCopy("Strong#Pass!2026".toCharArray()),
                    otpUri = SecretChars.wrapCopy(
                        "otpauth://totp/GitHub?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30".toCharArray()
                    ),
                    category = EntryCategory.LOGIN
                )
            ).getOrThrow()

            val detail = assertNotNull(manager.readEntryDetail(entryId))
            assertTrue(detail.hasOtp)
            assertEquals(TotpConfigStatus.VALID, detail.totpMetadata?.status)
            assertEquals(8, detail.totpMetadata?.digits)

            // Generate live code and confirm copyEntryOtp copies ephemeral digits, NOT raw otpauth URI
            val snapshot = assertNotNull(manager.generateEntryTotpCode(entryId))
            val expectedCode = snapshot.use { snap ->
                assertEquals(8, snap.digits)
                assertEquals(30, snap.periodSeconds)
                snap.code.useChars { it.concatToString() }
            }
            assertTrue(snapshot.code.isDestroyed)
            assertEquals(8, expectedCode.length)
            assertTrue(expectedCode.all { it.isDigit() })

            assertTrue(manager.copyEntryOtp(entryId))
            val copied = harness.clipboard.lastSensitiveChars?.concatToString()
            assertEquals(expectedCode, copied)
            assertFalse(copied.orEmpty().contains("otpauth://"))
            assertFalse(copied.orEmpty().contains("GEZDGNBV"))

            // StateFlow must NEVER leak the seed or generated code
            val stateDump = manager.state.value.toString()
            assertFalse(stateDump.contains("GEZDGNBV"))
            assertFalse(stateDump.contains(expectedCode))
        } finally {
            appScope.cancel()
        }
    }
}
