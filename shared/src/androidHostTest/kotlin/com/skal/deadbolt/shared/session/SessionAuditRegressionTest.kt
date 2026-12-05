package com.skal.deadbolt.shared.session

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.platform.biometrics.BiometricResult
import com.skal.deadbolt.core.platform.biometrics.HardwareSecurityTier
import com.skal.deadbolt.core.platform.security.LockReason
import kotlin.coroutines.CoroutineContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest

@OptIn(ExperimentalCoroutinesApi::class)
class SessionAuditRegressionTest {

    @Test
    fun screenOffDuringInFlightUnlockCancelsUnlockAndLeavesZeroRamSecrets() = runTest {
        val mainDispatcher = StandardTestDispatcher(testScheduler)
        val appScope = CoroutineScope(SupervisorJob() + mainDispatcher)
        val gate = CompletableDeferred<Unit>()
        val gatedCryptoDispatcher = object : CoroutineDispatcher() {
            override fun dispatch(context: CoroutineContext, block: Runnable) {
                appScope.launch {
                    gate.await()
                    block.run()
                }
            }
        }
        try {
            // Setup vault using fast unconfined harness on shared storage
            val storage = TestPrivateStorage()
            val setupHarness = buildTestHarness(appScope, storage = storage)
            assertTrue(
                setupHarness.container.sessionManager.createVault(
                    vaultName = "RaceTest",
                    masterPassword = SecretChars.wrapCopy("race-master-passphrase".toCharArray())
                ).isSuccess
            )
            setupHarness.container.sessionManager.lockNow(LockReason.USER_MANUAL)

            // Now build harness with gated crypto dispatcher to simulate slow Argon2id
            val harness = buildTestHarness(
                scope = appScope,
                storage = storage,
                cryptoDispatcher = gatedCryptoDispatcher
            )
            val manager = harness.container.sessionManager
            assertIs<VaultSessionState.Locked>(manager.state.value)

            val unlockDeferred = async(mainDispatcher) {
                manager.unlockWithCredentials(
                    masterPassword = SecretChars.wrapCopy("race-master-passphrase".toCharArray())
                )
            }
            runCurrent()

            // Screen turns OFF while Argon2id is still in-flight!
            harness.autoLock.onScreenOff()
            runCurrent()

            // Release Argon2id completion
            gate.complete(Unit)
            runCurrent()
            val outcome = unlockDeferred.await()

            assertEquals(UnlockOutcome.Cancelled, outcome)
            assertIs<VaultSessionState.Locked>(manager.state.value)
            assertFalse(manager.hasLiveSecretsInMemory())
        } finally {
            appScope.cancel()
        }
    }

    @Test
    fun cancelledBiometricReEnrollmentPreservesPreviousWorkingEnrollment() = runTest {
        val mainDispatcher = StandardTestDispatcher(testScheduler)
        val appScope = CoroutineScope(SupervisorJob() + mainDispatcher)
        try {
            val harness = buildTestHarness(appScope)
            val manager = harness.container.sessionManager
            assertTrue(
                manager.createVault(
                    vaultName = "BioSafe",
                    masterPassword = SecretChars.wrapCopy("bio-master-passphrase".toCharArray()),
                    enableBiometrics = true
                ).isSuccess
            )
            val originalBlob = assertNotNull(harness.container.biometricBlobStore.load())

            // Simulate user cancelling a second enableBiometrics() attempt
            harness.biometrics.simulateCancelOnWrap = true
            val secondWrap = manager.enableBiometrics()
            assertIs<BiometricResult.Cancelled>(secondWrap)
            harness.biometrics.simulateCancelOnWrap = false

            // Original blob and hardware key must remain intact and still unlock the vault
            val survivingBlob = assertNotNull(harness.container.biometricBlobStore.load())
            assertEquals(originalBlob.keyAlias, survivingBlob.keyAlias)

            manager.lockNow(LockReason.USER_MANUAL)
            val unlockOutcome = manager.unlockWithBiometrics()
            assertEquals(UnlockOutcome.Success, unlockOutcome)
            assertEquals(
                HardwareSecurityTier.STRONGBOX,
                assertIs<VaultSessionState.Unlocked>(manager.state.value).hardwareTier
            )
        } finally {
            appScope.cancel()
        }
    }

    @Test
    fun biometricUnlockSucceedsWhenSystemPromptTriggersBackgroundEventDuringExemption() = runTest {
        val mainDispatcher = StandardTestDispatcher(testScheduler)
        val appScope = CoroutineScope(SupervisorJob() + mainDispatcher)
        try {
            val harness = buildTestHarness(appScope)
            val manager = harness.container.sessionManager
            assertTrue(
                manager.createVault(
                    vaultName = "BioPromptBg",
                    masterPassword = SecretChars.wrapCopy("bio-prompt-passphrase".toCharArray()),
                    enableBiometrics = true
                ).isSuccess
            )
            manager.lockNow(LockReason.USER_MANUAL)

            // Simulate Android firing ON_STOP / onAppBackgrounded while BiometricPrompt is open
            harness.biometrics.autoLockObserver = {
                harness.autoLock.onAppBackgrounded()
                harness.autoLock.isSystemDialogExempt
            }

            val unlockOutcome = manager.unlockWithBiometrics()
            assertEquals(UnlockOutcome.Success, unlockOutcome)
            assertTrue(harness.biometrics.wasExemptDuringLastPrompt)
            assertFalse(
                harness.autoLock.isInBackground,
                "Background event during system dialog exemption must not poison isInBackground"
            )
            assertIs<VaultSessionState.Unlocked>(manager.state.value)
        } finally {
            appScope.cancel()
        }
    }

    @Test
    fun backupCounterFailureAfterAtomicVaultWriteDoesNotDesyncRamFromDisk() = runTest {
        val mainDispatcher = StandardTestDispatcher(testScheduler)
        val appScope = CoroutineScope(SupervisorJob() + mainDispatcher)
        try {
            val harness = buildTestHarness(appScope)
            val manager = harness.container.sessionManager
            assertTrue(
                manager.createVault(
                    vaultName = "SyncCheck",
                    masterPassword = SecretChars.wrapCopy("sync-master-passphrase".toCharArray())
                ).isSuccess
            )

            // Force backup state counter write to fail right after the atomic vault write commits
            harness.storage.getBackupStateByteStore().failNextWrite = true

            val createRes = manager.createEntry(
                EntryDraft(
                    title = "PostCommitEntry",
                    username = "alice",
                    password = SecretChars.wrapCopy("EntrySecret#123".toCharArray())
                )
            )
            assertTrue(createRes.isSuccess, "Entry save must still succeed when backup counter write fails")
            val createdId = createRes.getOrThrow()

            val unlockedState = assertIs<VaultSessionState.Unlocked>(manager.state.value)
            assertTrue(
                unlockedState.vaultSnapshot.entries.any { it.uuid == createdId },
                "RAM snapshot must include the newly committed entry"
            )

            // Re-unlock from disk and confirm the entry is also persisted on disk (no RAM/disk desync)
            manager.lockNow(LockReason.USER_MANUAL)
            val unlockOutcome = manager.unlockWithCredentials(
                masterPassword = SecretChars.wrapCopy("sync-master-passphrase".toCharArray())
            )
            assertEquals(UnlockOutcome.Success, unlockOutcome)
            val reloadedState = assertIs<VaultSessionState.Unlocked>(manager.state.value)
            assertTrue(
                reloadedState.vaultSnapshot.entries.any { it.uuid == createdId },
                "Disk vault must match RAM state and contain the committed entry"
            )
        } finally {
            appScope.cancel()
        }
    }
}
