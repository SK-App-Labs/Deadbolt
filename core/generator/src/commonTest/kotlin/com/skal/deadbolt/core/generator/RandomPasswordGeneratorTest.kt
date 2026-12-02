package com.skal.deadbolt.core.generator

import com.skal.deadbolt.core.generator.random.PasswordSpec
import com.skal.deadbolt.core.generator.random.RandomPasswordGenerator
import kotlin.math.abs
import kotlin.math.log2
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class RandomPasswordGeneratorTest {

    private val generator = RandomPasswordGenerator()

    @Test
    fun presetsAndBoundaryLengthsProduceValidPasswords() {
        val specs = listOf(
            GeneratorPresets.STANDARD_LOGIN,
            GeneratorPresets.MAX_STRENGTH,
            PasswordSpec(length = 8),
            PasswordSpec(length = 64),
            PasswordSpec(length = 128)
        )

        for (spec in specs) {
            generator.generate(spec).use { secret ->
                assertEquals(spec.length, secret.size)
                secret.useChars { chars ->
                    assertTrue(chars.any { it in 'A'..'Z' })
                    assertTrue(chars.any { it in 'a'..'z' })
                    assertTrue(chars.any { it in '0'..'9' })
                    assertTrue(chars.any { it in PasswordSpec.DEFAULT_SYMBOL_POOL })
                }
            }
        }
    }

    @Test
    fun invalidSpecsAreRejected() {
        assertFailsWith<IllegalArgumentException> { PasswordSpec(length = 7) }
        assertFailsWith<IllegalArgumentException> { PasswordSpec(length = 129) }
        assertFailsWith<IllegalArgumentException> {
            PasswordSpec(
                includeUppercase = false,
                includeLowercase = false,
                includeDigits = false,
                includeSymbols = false
            )
        }
        assertFailsWith<IllegalArgumentException> {
            PasswordSpec(customSymbols = "!@# ")
        }
        assertFailsWith<IllegalArgumentException> {
            PasswordSpec(customSymbols = "\n!")
        }
        assertFailsWith<IllegalArgumentException> {
            PasswordSpec(customSymbols = "|", excludeAmbiguous = true)
        }
    }

    @Test
    fun excludeAmbiguousRemovesAllLookalikeCharacters() {
        val spec = PasswordSpec(
            length = 40,
            includeUppercase = true,
            includeLowercase = true,
            includeDigits = true,
            includeSymbols = true,
            customSymbols = "!@#$|%",
            excludeAmbiguous = true
        )
        repeat(500) {
            generator.generate(spec).use { secret ->
                secret.useChars { chars ->
                    for (ch in chars) {
                        assertTrue(
                            ch !in PasswordSpec.AMBIGUOUS_CHARS,
                            "Ambiguous character '$ch' must not appear"
                        )
                    }
                }
            }
        }
    }

    @Test
    fun customSymbolsRestrictsSymbolOutputStrictly() {
        val allowedSymbols = setOf('!', '?')
        val spec = PasswordSpec(
            length = 32,
            includeUppercase = false,
            includeLowercase = true,
            includeDigits = false,
            includeSymbols = true,
            customSymbols = "!!??"
        )
        repeat(100) {
            generator.generate(spec).use { secret ->
                secret.useChars { chars ->
                    val symbolsFound = chars.filter { it !in 'a'..'z' }
                    assertTrue(symbolsFound.isNotEmpty())
                    assertTrue(symbolsFound.all { it in allowedSymbols })
                }
            }
        }
    }

    @Test
    fun fisherYatesShuffleDistributesRequiredClassesAcrossSecondHalf() {
        val spec = PasswordSpec(
            length = 12,
            includeUppercase = true,
            includeLowercase = true,
            includeDigits = true,
            includeSymbols = true,
            requireEachSelectedClass = true
        )

        var upperSecondHalf = 0
        var lowerSecondHalf = 0
        var digitSecondHalf = 0
        var symbolSecondHalf = 0

        repeat(1_000) {
            generator.generate(spec).use { secret ->
                secret.useChars { chars ->
                    for (idx in 6 until 12) {
                        when (chars[idx]) {
                            in 'A'..'Z' -> upperSecondHalf++
                            in 'a'..'z' -> lowerSecondHalf++
                            in '0'..'9' -> digitSecondHalf++
                            else -> symbolSecondHalf++
                        }
                    }
                }
            }
        }

        // With 1,000 passwords and unbiased shuffle, each class appears well over 400 times in indices 6..11
        assertTrue(upperSecondHalf > 400, "Uppercase count in second half too low: $upperSecondHalf")
        assertTrue(lowerSecondHalf > 400, "Lowercase count in second half too low: $lowerSecondHalf")
        assertTrue(digitSecondHalf > 400, "Digit count in second half too low: $digitSecondHalf")
        assertTrue(symbolSecondHalf > 400, "Symbol count in second half too low: $symbolSecondHalf")
    }

    @Test
    fun deterministicGenerationWithScriptedRandomMatchesExactSelectionAndShuffle() {
        val spec = PasswordSpec(
            length = 8,
            includeUppercase = true,   // 0 -> 'A'
            includeLowercase = true,   // 1 -> 'b'
            includeDigits = true,      // 2 -> '2'
            includeSymbols = true,     // 0 -> '!' (custom "!@")
            customSymbols = "!@",
            requireEachSelectedClass = true
        )
        // Union pool: 26 upper + 26 lower + 10 digits + 2 symbols = 64
        // Initial 8 chars before shuffle: ['A', 'b', '2', '!', 'A', 'B', 'C', 'D']
        // Fisher-Yates for i = 7 downTo 1: identity swaps (j = i) except i=7 swaps with 0 -> 'D' at 0, 'A' at 7
        val scripted = ScriptedSecureRandomProvider(
            intArrayOf(
                0, 1, 2, 0,          // required: 'A', 'b', '2', '!'
                0, 1, 2, 3,          // remaining from union: 'A', 'B', 'C', 'D'
                0, 6, 5, 4, 3, 2, 1  // shuffle: swap(7,0), then no-op swaps
            )
        )
        val deterministicGen = RandomPasswordGenerator(scripted)
        deterministicGen.generate(spec).use { secret ->
            assertContentEquals("Db2!ABCA".toCharArray(), secret.copyChars())
        }
    }

    @Test
    fun inclusionExclusionEntropyIsAccurateAndNeverOverstates() {
        val constrained = PasswordSpec(length = 8, requireEachSelectedClass = true)
        val unconstrained = PasswordSpec(length = 8, requireEachSelectedClass = false)

        val constrainedBits = generator.calculateEntropyBits(constrained)
        val unconstrainedBits = generator.calculateEntropyBits(unconstrained)

        // Pool = 26 + 26 + 10 + 23 = 85; unconstrained = 8 * log2(85) ≈ 51.275 bits
        val expectedUnconstrained = 8.0 * log2(85.0)
        assertTrue(abs(unconstrainedBits - expectedUnconstrained) < 1e-9)
        // Constrained space is strictly smaller than unconstrained space (p_valid ≈ 0.453 -> ~1.14 bits less)
        assertTrue(constrainedBits < unconstrainedBits)
        assertTrue(constrainedBits > unconstrainedBits - 2.0)

        // Exact check for 2 classes: digits (10) + customSymbols ("!", 1), length = 8
        // Valid count = 11^8 - 10^8 - 1^8 = 214_358_881 - 100_000_000 - 1 = 114_358_880
        val exactSpec = PasswordSpec(
            length = 8,
            includeUppercase = false,
            includeLowercase = false,
            includeDigits = true,
            includeSymbols = true,
            customSymbols = "!",
            requireEachSelectedClass = true
        )
        val expectedExactBits = log2(114_358_880.0)
        assertTrue(abs(generator.calculateEntropyBits(exactSpec) - expectedExactBits) < 1e-9)
    }
}
