package com.skal.deadbolt.core.generator.random

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.random.SecureRandomProvider
import com.skal.deadbolt.core.crypto.random.platformSecureRandom
import kotlin.math.log2
import kotlin.math.pow

data class PasswordSpec(
    val length: Int = DEFAULT_LENGTH,
    val includeUppercase: Boolean = true,
    val includeLowercase: Boolean = true,
    val includeDigits: Boolean = true,
    val includeSymbols: Boolean = true,
    val customSymbols: String? = null,
    val excludeAmbiguous: Boolean = false,
    val requireEachSelectedClass: Boolean = true
) {
    init {
        require(length in MIN_LENGTH..MAX_LENGTH) {
            "Password length must be in $MIN_LENGTH..$MAX_LENGTH, got $length"
        }
        if (customSymbols != null) {
            for (ch in customSymbols) {
                require(ch.code in 0x21..0x7E) {
                    "customSymbols must contain only printable non-whitespace ASCII characters."
                }
            }
        }

        val pools = resolveActivePools()
        require(pools.isNotEmpty()) {
            "At least one character class must be enabled and yield a non-empty character pool."
        }
        if (requireEachSelectedClass) {
            require(length >= pools.size) {
                "Password length ($length) must be >= active character class count (${pools.size})."
            }
        }
    }

    internal fun resolveActivePools(): List<CharArray> {
        val result = mutableListOf<CharArray>()
        if (includeUppercase) {
            val pool = filterPool(UPPERCASE_POOL, excludeAmbiguous)
            if (pool.isNotEmpty()) result.add(pool)
        }
        if (includeLowercase) {
            val pool = filterPool(LOWERCASE_POOL, excludeAmbiguous)
            if (pool.isNotEmpty()) result.add(pool)
        }
        if (includeDigits) {
            val pool = filterPool(DIGIT_POOL, excludeAmbiguous)
            if (pool.isNotEmpty()) result.add(pool)
        }
        if (includeSymbols) {
            val rawSymbols = customSymbols?.toCharArray() ?: DEFAULT_SYMBOL_POOL
            val pool = filterPool(rawSymbols, excludeAmbiguous)
            require(pool.isNotEmpty()) {
                "Symbol pool is empty after filtering ambiguous characters."
            }
            result.add(pool)
        }
        return result
    }

    companion object {
        const val MIN_LENGTH: Int = 8
        const val MAX_LENGTH: Int = 128
        const val DEFAULT_LENGTH: Int = 20

        private val UPPERCASE_POOL: CharArray = ('A'..'Z').toList().toCharArray()
        private val LOWERCASE_POOL: CharArray = ('a'..'z').toList().toCharArray()
        private val DIGIT_POOL: CharArray = ('0'..'9').toList().toCharArray()
        val DEFAULT_SYMBOL_POOL: CharArray = "!@#$%^&*()-_=+[]{};:,.?".toCharArray()

        val AMBIGUOUS_CHARS: Set<Char> = setOf('0', 'O', 'o', '1', 'l', 'I', '|')

        private fun filterPool(source: CharArray, excludeAmbiguous: Boolean): CharArray {
            val seen = linkedSetOf<Char>()
            for (ch in source) {
                if (excludeAmbiguous && ch in AMBIGUOUS_CHARS) continue
                seen.add(ch)
            }
            return seen.toCharArray()
        }
    }
}

/**
 * Unbiased, CSPRNG-backed random password generator with zero immutable [String] allocations
 * and exact inclusion-exclusion entropy calculation.
 */
class RandomPasswordGenerator(
    private val random: SecureRandomProvider = platformSecureRandom()
) {

    fun generate(spec: PasswordSpec): SecretChars {
        val pools = spec.resolveActivePools()
        val unionPool = buildUnionPool(pools)
        val chars = CharArray(spec.length)

        try {
            var cursor = 0
            if (spec.requireEachSelectedClass) {
                for (pool in pools) {
                    chars[cursor++] = pool[random.nextInt(pool.size)]
                }
            }
            while (cursor < chars.size) {
                chars[cursor++] = unionPool[random.nextInt(unionPool.size)]
            }

            // Unbiased Fisher–Yates shuffle so required classes never sit in predictable leading slots
            for (i in (chars.size - 1) downTo 1) {
                val j = random.nextInt(i + 1)
                val tmp = chars[i]
                chars[i] = chars[j]
                chars[j] = tmp
            }

            return SecretChars.adopt(chars)
        } catch (t: Throwable) {
            chars.fill('\u0000')
            throw t
        } finally {
            unionPool.fill('\u0000')
            pools.forEach { it.fill('\u0000') }
        }
    }

    /**
     * Computes exact combinatorial entropy in bits:
     * - Unconstrained: `L * log2(|U|)`
     * - Constrained (`requireEachSelectedClass == true`): exact inclusion-exclusion over the active
     *   pools factored by `|U|^L` so it never overflows `Double` even at `L = 128`.
     */
    fun calculateEntropyBits(spec: PasswordSpec): Double {
        val pools = spec.resolveActivePools()
        val unionPool = buildUnionPool(pools)
        try {
            val unionSize = unionPool.size.toDouble()
            val unconstrainedBits = spec.length.toDouble() * log2(unionSize)
            if (!spec.requireEachSelectedClass || pools.size <= 1) {
                return unconstrainedBits
            }

            val k = pools.size
            val poolSets = pools.map { it.toSet() }
            val subsetCount = 1 shl k
            var validProbability = 0.0

            for (mask in 0 until subsetCount) {
                var excludedClasses = 0
                for (bit in 0 until k) {
                    if ((mask and (1 shl bit)) != 0) excludedClasses++
                }

                var remainingChars = 0
                for (ch in unionPool) {
                    var inExcluded = false
                    for (bit in 0 until k) {
                        if ((mask and (1 shl bit)) != 0 && ch in poolSets[bit]) {
                            inExcluded = true
                            break
                        }
                    }
                    if (!inExcluded) remainingChars++
                }

                val ratio = remainingChars.toDouble() / unionSize
                val term = if (ratio == 0.0) 0.0 else ratio.pow(spec.length.toDouble())
                validProbability += if (excludedClasses % 2 == 0) term else -term
            }

            if (validProbability <= 0.0) {
                return 0.0
            }
            return (unconstrainedBits + log2(validProbability)).coerceAtLeast(0.0)
        } finally {
            unionPool.fill('\u0000')
            pools.forEach { it.fill('\u0000') }
        }
    }

    private fun buildUnionPool(pools: List<CharArray>): CharArray {
        val union = linkedSetOf<Char>()
        for (pool in pools) {
            for (ch in pool) {
                union.add(ch)
            }
        }
        return union.toCharArray()
    }
}
