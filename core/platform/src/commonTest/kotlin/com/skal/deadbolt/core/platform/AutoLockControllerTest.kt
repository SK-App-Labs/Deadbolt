package com.skal.deadbolt.core.platform

import com.skal.deadbolt.core.platform.security.AutoLockConfig
import com.skal.deadbolt.core.platform.security.AutoLockController
import com.skal.deadbolt.core.platform.security.LockReason
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest

@OptIn(ExperimentalCoroutinesApi::class)
class AutoLockControllerTest {

    @Test
    fun backgroundGraceIdleInteractionAndScreenOffOverrideExemption() = runTest {
        val events = mutableListOf<LockReason>()
        val controller = AutoLockController(
            scope = backgroundScope,
            initialConfig = AutoLockConfig(
                lockOnBackground = true,
                lockOnScreenOff = true,
                idleTimeoutSeconds = 60,
                backgroundGraceSeconds = 0
            )
        )
        backgroundScope.launch { controller.lockEvents.collect { events.add(it) } }
        runCurrent()

        // 1. Immediate background lock when grace == 0
        controller.setVaultUnlocked(true)
        controller.onAppBackgrounded()
        runCurrent()
        assertFalse(controller.isVaultUnlocked)
        assertEquals(listOf(LockReason.BACKGROUNDED), events)

        // 2. Grace period respected & cancelled when foregrounded in time
        controller.updateConfig(AutoLockConfig(idleTimeoutSeconds = 60, backgroundGraceSeconds = 10))
        controller.setVaultUnlocked(true)
        controller.onAppBackgrounded()
        advanceTimeBy(5_000L)
        runCurrent()
        assertTrue(controller.isVaultUnlocked)
        controller.onAppForegrounded()
        advanceTimeBy(10_000L)
        runCurrent()
        assertTrue(controller.isVaultUnlocked)

        // 3. Idle timeout resets on user interaction
        advanceTimeBy(45_000L) // 55s since foreground
        runCurrent()
        assertTrue(controller.isVaultUnlocked)
        controller.onUserInteraction() // resets 60s timer
        advanceTimeBy(55_000L)
        runCurrent()
        assertTrue(controller.isVaultUnlocked)
        advanceTimeBy(5_000L) // hits 60s
        runCurrent()
        assertFalse(controller.isVaultUnlocked)
        assertEquals(LockReason.IDLE_TIMEOUT, events.last())

        // 4. System dialog exemption suppresses background lock (SAF picker), restores even on throw
        controller.updateConfig(AutoLockConfig(idleTimeoutSeconds = 60, backgroundGraceSeconds = 0))
        controller.setVaultUnlocked(true)
        assertFailsWith<IllegalStateException> {
            controller.withSystemDialogExemption {
                controller.onAppBackgrounded()
                runCurrent()
                assertTrue(controller.isVaultUnlocked, "SAF exemption must suppress background lock")
                throw IllegalStateException("SAF error")
            }
        }
        assertFalse(controller.isSystemDialogExempt)
        assertTrue(controller.isVaultUnlocked)

        // 5. Screen-off ALWAYS locks immediately even inside system dialog exemption
        controller.withSystemDialogExemption {
            controller.onScreenOff()
            runCurrent()
            assertFalse(controller.isVaultUnlocked, "ACTION_SCREEN_OFF must override dialog exemption")
            assertEquals(LockReason.SCREEN_OFF, events.last())
        }
    }
}
