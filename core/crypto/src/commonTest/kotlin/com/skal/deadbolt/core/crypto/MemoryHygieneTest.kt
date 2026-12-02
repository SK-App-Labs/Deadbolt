package com.skal.deadbolt.core.crypto

import com.skal.deadbolt.core.crypto.memory.ConstantTime
import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class MemoryHygieneTest {

    @Test
    fun secretBytesCloseZeroesBackingArrayAndRejectsSubsequentReads() {
        val raw = byteArrayOf(0x11, 0x22, 0x33, 0x44, 0x55)
        val secret = SecretBytes.adopt(raw)

        assertFalse(secret.isDestroyed)
        assertEquals(5, secret.size)
        assertEquals("SecretBytes(REDACTED)", secret.toString())

        secret.close()

        assertTrue(secret.isDestroyed)
        assertContentEquals(ByteArray(5), raw)
        assertEquals("SecretBytes(REDACTED)", secret.toString())

        assertFailsWith<IllegalStateException> { secret.size }
        assertFailsWith<IllegalStateException> { secret.copyBytes() }
        assertFailsWith<IllegalStateException> { secret.useBytes { it.size } }

        // Idempotent close
        secret.close()
    }

    @Test
    fun secretBytesWrapCopyIsolatesFromCallerMutation() {
        val caller = byteArrayOf(1, 2, 3, 4)
        val secret = SecretBytes.wrapCopy(caller)
        caller.fill(0)

        secret.use { s ->
            assertContentEquals(byteArrayOf(1, 2, 3, 4), s.copyBytes())
        }
        assertTrue(secret.isDestroyed)
    }

    @Test
    fun secretCharsCloseZeroesBackingArrayAndRedactsToString() {
        val raw = charArrayOf('P', 'a', 's', 's', '!', '9')
        val secret = SecretChars.adopt(raw)

        assertFalse(secret.isDestroyed)
        assertEquals(6, secret.size)
        assertEquals("SecretChars(REDACTED)", secret.toString())

        secret.close()

        assertTrue(secret.isDestroyed)
        assertContentEquals(CharArray(6) { '\u0000' }, raw)
        assertEquals("SecretChars(REDACTED)", secret.toString())

        assertFailsWith<IllegalStateException> { secret.size }
        assertFailsWith<IllegalStateException> { secret.copyChars() }
        assertFailsWith<IllegalStateException> { secret.useChars { it.size } }
        assertFailsWith<IllegalStateException> { secret.toUtf8SecretBytes() }
    }

    @Test
    fun secretCharsToUtf8HandlesAsciiAccentedLatinTamilAndEmojiSurrogatePairs() {
        val samples = listOf(
            "Deadbolt!@#123",
            "café naïve résumé ñ ü ß",
            "வணக்கம் தமிழ் கடவுச்சொல்",
            "🔐🛡️🚀👨👩👧"
        )
        for (expectedText in samples) {
            val expectedUtf8 = expectedText.encodeToByteArray()
            SecretChars.wrapCopy(expectedText.toCharArray()).use { secretChars ->
                secretChars.toUtf8SecretBytes().use { secretBytes ->
                    val actual = secretBytes.copyBytes()
                    try {
                        assertContentEquals(expectedUtf8, actual)
                    } finally {
                        actual.fill(0)
                    }
                }
            }
        }
    }

    @Test
    fun secretCharsToUtf8ReplacesUnpairedSurrogateWithReplacementChar() {
        val unpaired = charArrayOf('A', '\uD83D', 'B')
        SecretChars.wrapCopy(unpaired).use { secretChars ->
            secretChars.toUtf8SecretBytes().use { secretBytes ->
                // 'A' (0x41), U+FFFD (EF BF BD), 'B' (0x42)
                assertContentEquals(
                    byteArrayOf(0x41, 0xEF.toByte(), 0xBF.toByte(), 0xBD.toByte(), 0x42),
                    secretBytes.copyBytes()
                )
            }
        }
    }

    @Test
    fun constantTimeEqualsAndSecretBytesEqualsWorkCorrectly() {
        val a = byteArrayOf(1, 2, 3, 4)
        val b = byteArrayOf(1, 2, 3, 4)
        val c = byteArrayOf(1, 2, 3, 5)
        val d = byteArrayOf(1, 2, 3)

        assertTrue(ConstantTime.constantTimeEquals(a, b))
        assertFalse(ConstantTime.constantTimeEquals(a, c))
        assertFalse(ConstantTime.constantTimeEquals(a, d))

        val s1 = SecretBytes.wrapCopy(a)
        val s2 = SecretBytes.wrapCopy(b)
        val s3 = SecretBytes.wrapCopy(c)
        try {
            assertEquals(s1, s2)
            assertNotEquals(s1, s3)
            assertEquals(s1.hashCode(), s2.hashCode())
        } finally {
            s1.close()
            s2.close()
            s3.close()
        }

        // Destroyed distinct instances are never equal
        assertFalse(s1 == s2)
    }
}
