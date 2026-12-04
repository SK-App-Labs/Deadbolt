package com.skal.deadbolt.shared.session

import com.skal.deadbolt.core.crypto.envelope.SecretKey128
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.platform.biometrics.BiometricResult
import com.skal.deadbolt.core.platform.biometrics.HardwareSecurityTier
import com.skal.deadbolt.core.platform.security.AutoLockConfig
import com.skal.deadbolt.core.platform.storage.DocumentExportResult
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
class MasterCredentialsAndEmergencyKitTest {

    @Test
    fun changeMasterCredentialsRewrapsBiometricsPersistsAutoLockAndExportsEmergencyKitSafely() = runTest {
        val appScope = CoroutineScope(SupervisorJob() + StandardTestDispatcher(testScheduler))
        try {
            val sharedStorage = TestPrivateStorage()
            val harness = buildTestHarness(appScope, storage = sharedStorage)
            val manager = harness.container.sessionManager

            val oldMaster = "old-correct-horse-battery-staple-alpha"
            val newMaster = "new-quantum-velvet-harbor-quartz-omega"

            assertTrue(
                manager.createVault(
                    vaultName = "Family Vault",
                    masterPassword = SecretChars.wrapCopy(oldMaster.toCharArray()),
                    enableBiometrics = false
                ).isSuccess
            )

            // 1. Enable & disable biometrics toggle inside settings
            val bioEnable = manager.enableBiometrics()
            assertIs<BiometricResult.Success<HardwareSecurityTier>>(bioEnable)
            assertTrue(harness.biometrics.wasExemptDuringLastPrompt)
            assertEquals(HardwareSecurityTier.STRONGBOX, assertIs<VaultSessionState.Unlocked>(manager.state.value).hardwareTier)

            manager.disableBiometrics()
            assertNull(assertIs<VaultSessionState.Unlocked>(manager.state.value).hardwareTier)
            assertNull(harness.container.biometricBlobStore.load())

            // Re-enable before credential rotation
            assertIs<BiometricResult.Success<HardwareSecurityTier>>(manager.enableBiometrics())

            // 2. Reject changeMasterCredentials when current password is wrong
            val wrongChange = manager.changeMasterCredentials(
                currentPassword = SecretChars.wrapCopy("definitely-wrong".toCharArray()),
                newPassword = SecretChars.wrapCopy(newMaster.toCharArray()),
                rewrapBiometrics = true
            )
            assertTrue(wrongChange.isFailure)

            // 3. Rotate master credentials with new SecretKey128 + biometric re-wrap
            val newSecretKey = SecretKey128.generate()
            val newSecretKeyFormatted = SecretKey128.format(newSecretKey)
            val newSecretKeyFormattedStr = newSecretKeyFormatted.useChars { it.concatToString() }

            val changeRes = manager.changeMasterCredentials(
                currentPassword = SecretChars.wrapCopy(oldMaster.toCharArray()),
                newPassword = SecretChars.wrapCopy(newMaster.toCharArray()),
                newSecretKey = newSecretKey,
                rewrapBiometrics = true
            )
            val changeOutcome = changeRes.getOrThrow()
            assertTrue(changeOutcome.biometricsRewrapped)
            assertNull(changeOutcome.biometricWarning)
            assertTrue(newSecretKey.isDestroyed)

            // 4. Export Emergency Kit PDF from unlocked session:
            //    - runs under system dialog exemption
            //    - NEVER contains Master Password
            //    - wipes input SecretChars and EmergencyKitData buffer after export
            val kitRes = manager.exportEmergencyKitPdf(
                secretKeyToInclude = newSecretKeyFormatted,
                backupLocationHint = "Encrypted USB Drive + Fireproof Safe"
            )
            assertIs<DocumentExportResult.Success>(kitRes)
            assertTrue(harness.pdfExporter.wasExemptDuringExport)
            assertEquals("Family Vault", harness.pdfExporter.lastVaultName)
            assertEquals("Encrypted USB Drive + Fireproof Safe", harness.pdfExporter.lastBackupHint)
            assertTrue(harness.pdfExporter.lastHadSecretKey)
            assertEquals(newSecretKeyFormattedStr, harness.pdfExporter.lastSecretKeyFormattedSnapshot)
            assertFalse(harness.pdfExporter.lastKdfSummary.orEmpty().contains(newMaster))
            assertTrue(newSecretKeyFormatted.isDestroyed)
            assertTrue(harness.pdfExporter.lastCapturedKitData?.secretKeyFormatted?.isDestroyed == true)

            // 5. Persist AutoLockConfig & verify cold restart reloads it automatically
            val customAutoLock = AutoLockConfig(
                lockOnBackground = false,
                lockOnScreenOff = true,
                idleTimeoutSeconds = 300,
                backgroundGraceSeconds = 15
            )
            manager.updateAutoLockConfig(customAutoLock)
            assertEquals(customAutoLock, harness.autoLock.config)
            assertEquals(customAutoLock, assertIs<VaultSessionState.Unlocked>(manager.state.value).autoLockConfig)

            // 6. Cancelled biometric re-wrap during credential change still commits disk & active key,
            //    turns off biometrics, and reports biometricWarning
            val thirdMaster = "third-obsidian-beacon-harbor-velvet-nebula"
            val currentSkForVerify = SecretKey128.parse(
                SecretChars.wrapCopy(newSecretKeyFormattedStr.toCharArray())
            )
            harness.biometrics.simulateCancelOnWrap = true
            val cancelledWrapRes = manager.changeMasterCredentials(
                currentPassword = SecretChars.wrapCopy(newMaster.toCharArray()),
                currentSecretKey = currentSkForVerify,
                newPassword = SecretChars.wrapCopy(thirdMaster.toCharArray()),
                rewrapBiometrics = true
            ).getOrThrow()
            harness.biometrics.simulateCancelOnWrap = false
            assertFalse(cancelledWrapRes.biometricsRewrapped)
            assertNotNull(cancelledWrapRes.biometricWarning)
            assertNull(assertIs<VaultSessionState.Unlocked>(manager.state.value).hardwareTier)
            assertNull(harness.container.biometricBlobStore.load())

            // Re-enable biometrics for the new thirdMaster key, then lock & test cold-start
            assertIs<BiometricResult.Success<HardwareSecurityTier>>(manager.enableBiometrics())

            // Lock vault: old password fails, biometric unwrap succeeds with re-wrapped key
            manager.lockNow()
            val oldUnlock = manager.unlockWithCredentials(
                masterPassword = SecretChars.wrapCopy(oldMaster.toCharArray())
            )
            assertIs<UnlockOutcome.WrongCredentials>(oldUnlock)

            val bioUnlock = manager.unlockWithBiometrics()
            assertIs<UnlockOutcome.Success>(bioUnlock)

            // Cold-start new container over same storage -> AutoLockConfig is hydrated!
            val restartedHarness = buildTestHarness(appScope, storage = sharedStorage)
            assertEquals(customAutoLock, restartedHarness.autoLock.config)
            assertNotNull(restartedHarness.container.biometricBlobStore.load())
        } finally {
            appScope.cancel()
        }
    }
}
