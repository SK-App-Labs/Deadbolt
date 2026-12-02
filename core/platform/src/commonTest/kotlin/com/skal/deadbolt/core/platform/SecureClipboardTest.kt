package com.skal.deadbolt.core.platform

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.platform.clipboard.ClipboardState
import com.skal.deadbolt.core.platform.clipboard.PlatformClipboardBackend
import com.skal.deadbolt.core.platform.clipboard.SecureClipboard
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest

@OptIn(ExperimentalCoroutinesApi::class)
class SecureClipboardTest {

    @Test
    fun countdownTicksToZeroWipesBackendAndRedactsStateToString() = runTest {
        val backend = FakeClipboardBackend()
        val clipboard = SecureClipboard(backend, backgroundScope)
        val secret = SecretChars.wrapCopy("UltraSecret!99".toCharArray())

        try {
            clipboard.copySecret("Password", secret, ttlSeconds = 30)
            val initial = assertIs<ClipboardState.Active>(clipboard.state.value)
            assertEquals(30, initial.remainingSeconds)
            assertFalse(initial.toString().contains("UltraSecret!99"))
            assertEquals(0, backend.clearCount)

            advanceTimeBy(10_000L)
            runCurrent()
            val mid = assertIs<ClipboardState.Active>(clipboard.state.value)
            assertEquals(20, mid.remainingSeconds)
            assertEquals(0, backend.clearCount)

            advanceTimeBy(20_000L)
            runCurrent()
            assertEquals(ClipboardState.Idle, clipboard.state.value)
            assertEquals(1, backend.clearCount)
        } finally {
            secret.close()
        }
    }

    @Test
    fun secondCopyCancelsFirstTimerPreventingPrematureWipe() = runTest {
        val backend = FakeClipboardBackend()
        val clipboard = SecureClipboard(backend, backgroundScope)
        val secretA = SecretChars.wrapCopy("Secret-A".toCharArray())
        val secretB = SecretChars.wrapCopy("Secret-B".toCharArray())

        try {
            clipboard.copySecret("Pass A", secretA, ttlSeconds = 30)
            advanceTimeBy(20_000L)
            runCurrent()
            assertEquals(10, assertIs<ClipboardState.Active>(clipboard.state.value).remainingSeconds)

            // Copy Secret B at t = 20s -> resets countdown to 30s with new token
            clipboard.copySecret("Pass B", secretB, ttlSeconds = 30)
            val stateB = assertIs<ClipboardState.Active>(clipboard.state.value)
            assertEquals("Pass B", stateB.label)
            assertEquals(30, stateB.remainingSeconds)

            // Advance 15s (to t = 35s, past Secret A's original 30s deadline)
            advanceTimeBy(15_000L)
            runCurrent()
            assertEquals(0, backend.clearCount, "Secret A's expired timer must NOT wipe Secret B")
            assertEquals(15, assertIs<ClipboardState.Active>(clipboard.state.value).remainingSeconds)

            // Advance remaining 15s (to t = 50s) -> Secret B wipes cleanly
            advanceTimeBy(15_000L)
            runCurrent()
            assertEquals(1, backend.clearCount)
            assertEquals(ClipboardState.Idle, clipboard.state.value)
        } finally {
            secretA.close()
            secretB.close()
        }
    }

    @Test
    fun clearNowImmediatelyWipesAndCancelsCountdown() = runTest {
        val backend = FakeClipboardBackend()
        val clipboard = SecureClipboard(backend, backgroundScope)

        clipboard.copyPlainText("Username", "alice@example.com", ttlSeconds = 30)
        assertIs<ClipboardState.Active>(clipboard.state.value)

        clipboard.clearNow()
        assertEquals(ClipboardState.Idle, clipboard.state.value)
        assertEquals(1, backend.clearCount)

        // Advancing past original TTL must not trigger a duplicate wipe
        advanceTimeBy(35_000L)
        runCurrent()
        assertEquals(1, backend.clearCount)
    }

    private class FakeClipboardBackend : PlatformClipboardBackend {
        var sensitiveWrites: Int = 0
        var plainWrites: Int = 0
        var clearCount: Int = 0

        override fun writeSensitive(label: String, chars: CharArray, ttlSeconds: Int) {
            sensitiveWrites++
        }

        override fun writePlainText(label: String, text: String, ttlSeconds: Int) {
            plainWrites++
        }

        override fun clear() {
            clearCount++
        }
    }
}
