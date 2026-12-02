package com.skal.deadbolt.core.generator

import com.skal.deadbolt.core.generator.passphrase.PassphraseCasing
import com.skal.deadbolt.core.generator.passphrase.PassphraseGenerator
import com.skal.deadbolt.core.generator.passphrase.PassphraseSpec
import com.skal.deadbolt.core.generator.passphrase.Wordlist
import kotlin.math.abs
import kotlin.math.log2
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class PassphraseGeneratorTest {

    private val generator = PassphraseGenerator()

    @Test
    fun presetsAndEntropyValuesMatchEffLargeWordlistMath() {
        val memorableBits = generator.calculateEntropyBits(GeneratorPresets.MEMORABLE_PASSPHRASE)
        val masterBits = generator.calculateEntropyBits(GeneratorPresets.MASTER_PASSWORD)

        assertTrue(abs(memorableBits - 6.0 * log2(7_776.0)) < 1e-9) // ~77.55 bits
        assertTrue(abs(masterBits - 7.0 * log2(7_776.0)) < 1e-9)    // ~90.47 bits

        generator.generate(GeneratorPresets.MEMORABLE_PASSPHRASE).use { secret ->
            secret.useChars { chars ->
                assertTrue(chars.count { it == '-' } >= 5)
                assertTrue(chars.none { it in 'A'..'Z' })
            }
        }
    }

    @Test
    fun wordCountsSeparatorsCasingAndIncludeNumberWorkAcrossAllModes() {
        val separators = listOf<Char?>('-', '.', '_', ' ', null)
        for (sep in separators) {
            for (casing in PassphraseCasing.entries) {
                val spec = PassphraseSpec(
                    wordCount = 5,
                    separator = sep,
                    casing = casing,
                    includeNumber = true
                )
                generator.generate(spec).use { secret ->
                    secret.useChars { chars ->
                        assertEquals(1, chars.count { it in '0'..'9' })
                        if (sep != null && sep != '-') {
                            assertEquals(4, chars.count { it == sep })
                        }
                        when (casing) {
                            PassphraseCasing.LOWERCASE -> assertTrue(chars.none { it in 'A'..'Z' })
                            PassphraseCasing.UPPERCASE -> assertTrue(chars.none { it in 'a'..'z' })
                            PassphraseCasing.TITLE_CASE -> assertTrue(chars.count { it in 'A'..'Z' } >= 5)
                            PassphraseCasing.RANDOM_WORD_UPPERCASE -> {
                                assertTrue(chars.any { it in 'A'..'Z' })
                                assertTrue(chars.any { it in 'a'..'z' })
                            }
                        }
                    }
                }
            }
        }

        // Verify extra entropy for RANDOM_WORD_UPPERCASE + includeNumber
        val spec = PassphraseSpec(
            wordCount = 6,
            casing = PassphraseCasing.RANDOM_WORD_UPPERCASE,
            includeNumber = true
        )
        val expected = 6.0 * log2(7_776.0) + log2(6.0) + log2(6.0) + log2(10.0)
        assertTrue(abs(generator.calculateEntropyBits(spec) - expected) < 1e-9)
    }

    @Test
    fun invalidPassphraseSpecsAreRejected() {
        assertFailsWith<IllegalArgumentException> { PassphraseSpec(wordCount = 3) }
        assertFailsWith<IllegalArgumentException> { PassphraseSpec(wordCount = 13) }
        assertFailsWith<IllegalArgumentException> { PassphraseSpec(separator = '\n') }
        assertFailsWith<IllegalArgumentException> { PassphraseSpec(separator = '\u0000') }
    }

    @Test
    fun deterministicGenerationWithScriptedRandomAndTinyWordlist() {
        val tinyWordlist = object : Wordlist {
            private val items = arrayOf("alpha", "bravo", "charlie", "delta")
            override val size: Int = items.size
            override fun get(index: Int): String = items[index]
        }
        val scripted = ScriptedSecureRandomProvider(
            intArrayOf(
                0, 2, 1, 3, // words: alpha, charlie, bravo, delta
                1,          // RANDOM_WORD_UPPERCASE index -> CHARLIE
                2,          // includeNumber word index -> bravo
                7           // digit -> '7'
            )
        )
        val gen = PassphraseGenerator(scripted, tinyWordlist)
        val spec = PassphraseSpec(
            wordCount = 4,
            separator = '_',
            casing = PassphraseCasing.RANDOM_WORD_UPPERCASE,
            includeNumber = true
        )
        gen.generate(spec).use { secret ->
            assertContentEquals("alpha_CHARLIE_bravo7_delta".toCharArray(), secret.copyChars())
        }
    }
}
