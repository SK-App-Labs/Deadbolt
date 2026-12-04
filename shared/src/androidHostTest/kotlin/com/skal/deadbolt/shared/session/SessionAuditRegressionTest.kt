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
}
