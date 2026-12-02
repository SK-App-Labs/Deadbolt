package com.skal.deadbolt.core.generator

import com.skal.deadbolt.core.crypto.primitives.platformDigestProvider
import com.skal.deadbolt.core.generator.passphrase.EffLargeWordlist
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class EffLargeWordlistTest {

    private val wordRegex = Regex("^[a-z]+(-[a-z]+)*$")

    @Test
    fun effLargeWordlistHasExactCountUniquenessFormatAnchorsAndSha256() {
        assertEquals(7_776, EffLargeWordlist.size)

        val seen = HashSet<String>(7_776)
        val canonicalBuilder = StringBuilder(64_000)

        for (i in 0 until EffLargeWordlist.size) {
            val word = EffLargeWordlist[i]
            assertTrue(word.isNotBlank(), "Word at index $i must not be blank")
            assertTrue(wordRegex.matches(word), "Word '$word' at index $i failed ASCII format check")
            assertTrue(seen.add(word), "Duplicate word '$word' at index $i")
            if (i > 0) canonicalBuilder.append('\n')
            canonicalBuilder.append(word)
        }
        assertEquals(7_776, seen.size)

        // Canonical official EFF Large Wordlist anchors
        assertEquals("abacus", EffLargeWordlist[0])          // 11111
        assertEquals("abdomen", EffLargeWordlist[1])         // 11112
        assertEquals("zoom", EffLargeWordlist[7_775])        // 66666

        // Verify exact SHA-256 of the canonical wordlist against generated integrity digest
        val actualDigest = platformDigestProvider()
            .sha256(canonicalBuilder.toString().encodeToByteArray())
            .toHexLower()
        assertEquals(EffLargeWordlist.expectedCanonicalSha256, actualDigest)
    }

    private fun ByteArray.toHexLower(): String {
        val hex = "0123456789abcdef"
        val out = CharArray(size * 2)
        for (i in indices) {
            val v = this[i].toInt() and 0xFF
            out[i * 2] = hex[v ushr 4]
            out[i * 2 + 1] = hex[v and 0x0F]
        }
        return out.concatToString()
    }
}
