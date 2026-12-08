package com.skal.deadbolt.autofill

import com.skal.deadbolt.core.crypto.memory.SecretChars
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class AutofillSaveStoreTest {

    @Test
    fun reinsertIfUnexpiredRespectsOriginalTtlAndClearAllWipesAllPendingSecrets() {
        val originalClock = AutofillSaveStore.elapsedRealtimeProvider
        val originalScheduler = AutofillSaveStore.scheduleExpiry
        var nowMs = 1_000_000L
        val scheduled = mutableListOf<Pair<Long, () -> Unit>>()
        AutofillSaveStore.elapsedRealtimeProvider = { nowMs }
        AutofillSaveStore.scheduleExpiry = { delayMs, action ->
            scheduled.add(delayMs to action)
        }
        AutofillSaveStore.clearAll()

        try {
            // 1. Put entry, consume it, verify reinsert succeeds before TTL_MS
            val pw1 = SecretChars.wrapCopy("SaveStoreSecret1!".toCharArray())
            val token1 = AutofillSaveStore.put(
                username = "alice@example.com",
                password = pw1,
                packageName = "com.example.app",
                packageCertSha256 = null,
                webDomain = null
            )
            assertTrue(scheduled.isNotEmpty())

            val consumed = assertNotNull(AutofillSaveStore.consume(token1))
            nowMs += AutofillSaveStore.EXPIRY_TTL_MS / 2
            assertTrue(AutofillSaveStore.reinsertIfUnexpired(consumed))
            assertFalse(pw1.isDestroyed)

            // 2. Advance past original TTL_MS -> reinsertIfUnexpired returns false and zeroes password
            val consumedAgain = assertNotNull(AutofillSaveStore.consume(token1))
            nowMs += AutofillSaveStore.EXPIRY_TTL_MS / 2 + 1L
            assertFalse(AutofillSaveStore.reinsertIfUnexpired(consumedAgain))
            assertTrue(pw1.isDestroyed)
            assertNull(AutofillSaveStore.consume(token1))

            // 3. Scheduled expiration runnable wipes an untouched entry once TTL_MS elapses
            scheduled.clear()
            val pwScheduled = SecretChars.wrapCopy("ScheduledExpire!".toCharArray())
            val tokenScheduled = AutofillSaveStore.put("eve", pwScheduled, "com.sched", null, null)
            assertEquals(1, scheduled.size)
            nowMs += AutofillSaveStore.EXPIRY_TTL_MS + 100L
            scheduled.single().second.invoke()
            assertTrue(pwScheduled.isDestroyed)
            assertNull(AutofillSaveStore.consume(tokenScheduled))

            // 4. Put multiple entries and verify clearAll() zeroes every pending SecretChars
            val pw2 = SecretChars.wrapCopy("SaveStoreSecret2!".toCharArray())
            val pw3 = SecretChars.wrapCopy("SaveStoreSecret3!".toCharArray())
            val token2 = AutofillSaveStore.put("bob", pw2, "com.two", null, null)
            val token3 = AutofillSaveStore.put("carol", pw3, "com.three", null, null)
            assertFalse(pw2.isDestroyed)
            assertFalse(pw3.isDestroyed)

            AutofillSaveStore.clearAll()
            assertTrue(pw2.isDestroyed)
            assertTrue(pw3.isDestroyed)
            assertNull(AutofillSaveStore.consume(token2))
            assertNull(AutofillSaveStore.consume(token3))
        } finally {
            AutofillSaveStore.clearAll()
            AutofillSaveStore.elapsedRealtimeProvider = originalClock
            AutofillSaveStore.scheduleExpiry = originalScheduler
        }
    }
}
