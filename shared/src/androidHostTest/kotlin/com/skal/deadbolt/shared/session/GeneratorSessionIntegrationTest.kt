package com.skal.deadbolt.shared.session

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.generator.GeneratorPresets
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest

@OptIn(ExperimentalCoroutinesApi::class)
class GeneratorSessionIntegrationTest {

    @Test
    fun generatorHistoryPersistsAcrossRelockPrunesToMax20AndStaysRedactedInStateFlow() = runTest {
        val appScope = CoroutineScope(SupervisorJob() + StandardTestDispatcher(testScheduler))
        try {
            val harness = buildTestHarness(appScope)
            val manager = harness.container.sessionManager
            val generator = harness.container.secretGenerator

            val masterPw = "maple-river-cobalt-lantern-quartz-harbor"
            assertTrue(
                manager.createVault(
                    vaultName = "GenVault",
                    masterPassword = SecretChars.wrapCopy(masterPw.toCharArray())
                ).isSuccess
            )

            var latestSecretText = ""
            repeat(22) { idx ->
                harness.clock.advanceBy(10)
                val generated = if (idx % 2 == 0) {
                    generator.generatePassword(GeneratorPresets.STANDARD_LOGIN)
                } else {
                    generator.generatePassphrase(GeneratorPresets.MEMORABLE_PASSPHRASE)
                }
                generated.use { gen ->
                    if (idx == 21) {
                        latestSecretText = gen.secret.useChars { it.concatToString() }
                    }
                    assertTrue(manager.recordGeneratedSecret(gen).isSuccess)
                }
            }

            // Auto-pruned to max 20 items & never leaks plaintext into VaultSessionState
            val history = manager.listGeneratorHistory()
            assertEquals(20, history.size)
            assertFalse(manager.state.value.toString().contains(latestSecretText))

            // Copy and scoped read of newest generator history item
            val newestId = history.first().id
            assertTrue(manager.copyGeneratorHistoryItem(newestId))
            assertEquals(latestSecretText, harness.clipboard.lastSensitiveChars?.concatToString())

            val revealed = assertNotNull(manager.readGeneratorHistorySecret(newestId))
            revealed.use { s ->
                assertEquals(latestSecretText, s.useChars { it.concatToString() })
            }
            assertTrue(revealed.isDestroyed)

            // Lock -> Unlock verifies encrypted persistence inside KDBX
            manager.lockNow()
            assertFalse(manager.hasLiveSecretsInMemory())
            val unlock = manager.unlockWithCredentials(
                masterPassword = SecretChars.wrapCopy(masterPw.toCharArray())
            )
            assertIs<UnlockOutcome.Success>(unlock)
            assertEquals(20, manager.listGeneratorHistory().size)

            // Clear generator history
            assertTrue(manager.clearGeneratorHistory().isSuccess)
            assertEquals(0, manager.listGeneratorHistory().size)

            // No-op clearGeneratorHistory when already empty must NOT re-encrypt or bump revision
            val revBeforeNoOp = assertIs<VaultSessionState.Unlocked>(manager.state.value).vaultRevision
            val changesBeforeNoOp = assertIs<VaultSessionState.Unlocked>(manager.state.value).backupState.changesSinceLastExport
            assertTrue(manager.clearGeneratorHistory().isSuccess)
            val afterNoOp = assertIs<VaultSessionState.Unlocked>(manager.state.value)
            assertEquals(revBeforeNoOp, afterNoOp.vaultRevision)
            assertEquals(changesBeforeNoOp, afterNoOp.backupState.changesSinceLastExport)
        } finally {
            appScope.cancel()
        }
    }
}
