package com.skal.deadbolt.core.crypto

import com.skal.deadbolt.core.crypto.random.platformSecureRandom
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class SecureRandomProviderTest {

    private val random = platformSecureRandom()

    @Test
    fun nextBytesAndNextSecretBytesEnforceSizeAndProduceDistinctOutput() {
        assertFailsWith<IllegalArgumentException> { random.nextBytes(-1) }
        assertFailsWith<IllegalArgumentException> { random.nextSecretBytes(-5) }

        assertEquals(0, random.nextBytes(0).size)
        val a = random.nextBytes(32)
        val b = random.nextBytes(32)
        assertEquals(32, a.size)
        assertEquals(32, b.size)
        assertFalse(a.contentEquals(b))

        random.nextSecretBytes(32).use { secret ->
            assertEquals(32, secret.size)
        }
    }

    @Test
    fun nextIntRejectsNonPositiveBoundsAndHandlesBoundOne() {
        assertFailsWith<IllegalArgumentException> { random.nextInt(0) }
        assertFailsWith<IllegalArgumentException> { random.nextInt(-1) }
        assertFailsWith<IllegalArgumentException> { random.nextInt(Int.MIN_VALUE) }

        repeat(20) {
            assertEquals(0, random.nextInt(1))
        }
    }

    @Test
    fun nextIntProducesUniformSampleWithinBounds() {
        val bound = 10
        val sampleCount = 20_000
        val counts = IntArray(bound)

        repeat(sampleCount) {
            val v = random.nextInt(bound)
            assertTrue(v in 0 until bound, "Value $v out of bounds [0, $bound)")
            counts[v]++
        }

        // Expected per bucket = 2,000 (stddev ~ 42.4); [1600, 2400] is > 9 sigma wide (zero flake risk)
        for (bucket in counts.indices) {
            assertTrue(
                counts[bucket] in 1600..2400,
                "Bucket $bucket count ${counts[bucket]} is outside uniform sanity range [1600, 2400]"
            )
        }
    }
}
