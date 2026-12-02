package com.skal.deadbolt.core.generator.strength

import com.skal.deadbolt.core.crypto.memory.SecretChars
import kotlin.math.log2
import kotlin.math.pow

enum class StrengthTier {
    VERY_WEAK,
    WEAK,
    FAIR,
    STRONG,
    VERY_STRONG;

    companion object {
        fun fromEntropyBits(bits: Double): StrengthTier = when {
            bits < 36.0 -> VERY_WEAK
            bits < 50.0 -> WEAK
            bits < 70.0 -> FAIR
            bits < 95.0 -> STRONG
            else -> VERY_STRONG
        }
    }
}

enum class StrengthWarning {
    EMPTY,
    TOO_SHORT,
    LOW_UNIQUE_CHARACTERS,
    REPEATED_SEQUENCE,
    ALPHABETICAL_OR_NUMERIC_SEQUENCE,
    KEYBOARD_WALK,
    SINGLE_CHARACTER_CLASS,
    COMMON_WEAK_PATTERN
}

data class PasswordStrengthReport(
    val length: Int,
    val estimatedEntropyBits: Double,
    val tier: StrengthTier,
    val warnings: Set<StrengthWarning>
)

/**
 * Offline, conservative password strength evaluator operating directly on [SecretChars]
 * via [SecretChars.useChars] with zero immutable plaintext [String] allocations.
 */
object PasswordStrengthEvaluator {

    private const val MIN_RECOMMENDED_LENGTH = 12
    private const val MIN_REPEAT_RUN = 3
    private const val MIN_ALPHA_NUM_SEQ = 4
    private const val MIN_KEYBOARD_WALK = 5

    private val KEYBOARD_ROWS: Array<CharArray> = arrayOf(
        "`1234567890-=".toCharArray(),
        "qwertyuiop[]\\".toCharArray(),
        "asdfghjkl;'".toCharArray(),
        "zxcvbnm,./".toCharArray(),
        "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.0p;/".toCharArray(),
        "qazwsxedcrfvtgbyhnujmikolp".toCharArray()
    )

    /** Substrings that always signify a weak password pattern regardless of surrounding characters. */
    private val WEAK_SUBSTRINGS: Array<CharArray> = arrayOf(
        "password".toCharArray(),
        "passw0rd".toCharArray(),
        "p@ssword".toCharArray(),
        "p@ssw0rd".toCharArray(),
        "qwerty".toCharArray(),
        "letmein".toCharArray(),
        "iloveyou".toCharArray(),
        "123456".toCharArray(),
        "654321".toCharArray(),
        "000000".toCharArray(),
        "111111".toCharArray(),
        "abc123".toCharArray(),
        "admin123".toCharArray(),
        "trustno1".toCharArray(),
        "deadbolt".toCharArray(),
        "keepass".toCharArray(),
        "zaq12wsx".toCharArray(),
        "qazwsx".toCharArray(),
        "asdfgh".toCharArray(),
        "zxcvbn".toCharArray()
    )

    /**
     * Single-word clichés flagged when they dominate a short password (`length <= word.size + 4`)
     * so legitimate multi-word Diceware passphrases are never falsely penalized.
     */
    private val SHORT_CLICHES: Array<CharArray> = arrayOf(
        "admin".toCharArray(),
        "welcome".toCharArray(),
        "dragon".toCharArray(),
        "monkey".toCharArray(),
        "shadow".toCharArray(),
        "master".toCharArray(),
        "football".toCharArray(),
        "baseball".toCharArray(),
        "sunshine".toCharArray(),
        "princess".toCharArray()
    )

    fun evaluate(secret: SecretChars): PasswordStrengthReport = secret.useChars { chars ->
        val length = chars.size
        if (length == 0) {
            return@useChars PasswordStrengthReport(
                length = 0,
                estimatedEntropyBits = 0.0,
                tier = StrengthTier.VERY_WEAK,
                warnings = setOf(StrengthWarning.EMPTY)
            )
        }

        val warnings = linkedSetOf<StrengthWarning>()
        if (length < MIN_RECOMMENDED_LENGTH) {
            warnings.add(StrengthWarning.TOO_SHORT)
        }

        var hasLower = false
        var hasUpper = false
        var hasDigit = false
        var hasNonAscii = false
        val uniqueChars = hashSetOf<Char>()
        val uniqueSymbols = hashSetOf<Char>()

        for (ch in chars) {
            uniqueChars.add(ch)
            when {
                ch in 'a'..'z' -> hasLower = true
                ch in 'A'..'Z' -> hasUpper = true
                ch in '0'..'9' -> hasDigit = true
                ch.code > 0x7E -> hasNonAscii = true
                else -> uniqueSymbols.add(ch)
            }
        }

        val hasSymbol = uniqueSymbols.isNotEmpty()
        val classCount = (if (hasLower) 1 else 0) +
            (if (hasUpper) 1 else 0) +
            (if (hasDigit) 1 else 0) +
            (if (hasSymbol) 1 else 0) +
            (if (hasNonAscii) 1 else 0)

        if (classCount <= 1 && length < 20) {
            warnings.add(StrengthWarning.SINGLE_CHARACTER_CLASS)
        }

        val isSinglePassphraseSeparatorOnly =
            uniqueSymbols.size == 1 && uniqueSymbols.first().let { it == '-' || it == '_' || it == '.' || it == ' ' }

        var poolSize = 0
        if (hasLower) poolSize += 26
        if (hasUpper) poolSize += 26
        if (hasDigit) poolSize += 10
        if (hasSymbol) {
            poolSize += when {
                isSinglePassphraseSeparatorOnly -> 2
                uniqueSymbols.size == 1 -> 4
                uniqueSymbols.size <= 3 -> 16
                else -> 32
            }
        }
        if (hasNonAscii) poolSize += 64
        if (poolSize < 2) poolSize = 2

        val penalized = BooleanArray(length)
        var penaltyReduction = 0.0

        // 1. Repeated characters (run >= 3) and repeated short chunks (e.g. "abcabcabc")
        val hasRepeated = markRepeatedPatterns(chars, penalized)
        if (hasRepeated) {
            warnings.add(StrengthWarning.REPEATED_SEQUENCE)
        }

        // 2. Alphabetical / numeric ascending or descending sequences (length >= 4)
        val hasSequence = markAlphaNumericSequences(chars, penalized)
        if (hasSequence) {
            warnings.add(StrengthWarning.ALPHABETICAL_OR_NUMERIC_SEQUENCE)
        }

        // 3. QWERTY keyboard walks (length >= 5)
        val hasKeyboardWalk = markKeyboardWalks(chars, penalized)
        if (hasKeyboardWalk) {
            warnings.add(StrengthWarning.KEYBOARD_WALK)
        }

        // 4. Common weak patterns (zero-String CharArray scan)
        val hasWeakPattern = markCommonWeakPatterns(chars, penalized)
        if (hasWeakPattern) {
            warnings.add(StrengthWarning.COMMON_WEAK_PATTERN)
        }

        for (flag in penalized) {
            if (flag) penaltyReduction += 0.80
        }

        // Expected unique count under uniform draws from poolSize: N * (1 - ((N-1)/N)^L)
        val expectedUnique = poolSize.toDouble() *
            (1.0 - ((poolSize - 1.0) / poolSize.toDouble()).pow(length.toDouble()))
        val uniqueRatioVsExpected = if (expectedUnique > 0.0) {
            (uniqueChars.size.toDouble() / expectedUnique).coerceIn(0.0, 1.0)
        } else {
            1.0
        }

        if (uniqueChars.size <= 3 || (length >= 8 && uniqueRatioVsExpected < 0.45)) {
            warnings.add(StrengthWarning.LOW_UNIQUE_CHARACTERS)
        }

        val effectiveLength = (length.toDouble() - penaltyReduction).coerceAtLeast(1.0)
        val bitsPerChar = log2(poolSize.toDouble())

        // Apply conservative natural-language damping when only letters + optional single separator
        val looksLikeWordPassphrase = !hasDigit && (!hasSymbol || isSinglePassphraseSeparatorOnly) &&
            !hasNonAscii && (hasLower xor hasUpper || (hasLower && hasUpper && isSinglePassphraseSeparatorOnly))
        val languageDamping = if (looksLikeWordPassphrase && length >= 16) 0.58 else 1.0

        val diversityFactor = if (uniqueRatioVsExpected < 0.70) {
            (uniqueRatioVsExpected / 0.70).coerceIn(0.15, 1.0)
        } else {
            1.0
        }

        var estimatedBits = effectiveLength * bitsPerChar * languageDamping * diversityFactor
        if (hasWeakPattern && length <= 14) {
            estimatedBits = minOf(estimatedBits, 28.0)
        }
        if (uniqueChars.size == 1) {
            estimatedBits = minOf(estimatedBits, log2(poolSize.toDouble()))
        }

        val finalBits = estimatedBits.coerceAtLeast(0.0)
        return@useChars PasswordStrengthReport(
            length = length,
            estimatedEntropyBits = finalBits,
            tier = StrengthTier.fromEntropyBits(finalBits),
            warnings = warnings
        )
    }

    private fun markRepeatedPatterns(chars: CharArray, penalized: BooleanArray): Boolean {
        var found = false
        // Consecutive identical character runs >= 3
        var i = 0
        while (i < chars.size) {
            var j = i + 1
            while (j < chars.size && chars[j] == chars[i]) j++
            val runLen = j - i
            if (runLen >= MIN_REPEAT_RUN) {
                found = true
                for (k in (i + 1) until j) {
                    penalized[k] = true
                }
            }
            i = j
        }

        // Repeated 2..4-char chunks occurring 3+ consecutive times (e.g. "ababab", "123123123")
        for (unitLen in 2..4) {
            var pos = 0
            while (pos + unitLen * 3 <= chars.size) {
                var repeats = 1
                while (pos + (repeats + 1) * unitLen <= chars.size &&
                    chunksEqual(chars, pos, pos + repeats * unitLen, unitLen)
                ) {
                    repeats++
                }
                if (repeats >= 3) {
                    found = true
                    for (k in (pos + unitLen) until (pos + repeats * unitLen)) {
                        penalized[k] = true
                    }
                    pos += repeats * unitLen
                } else {
                    pos++
                }
            }
        }
        return found
    }

    private fun chunksEqual(chars: CharArray, startA: Int, startB: Int, length: Int): Boolean {
        for (i in 0 until length) {
            if (chars[startA + i] != chars[startB + i]) return false
        }
        return true
    }

    private fun markAlphaNumericSequences(chars: CharArray, penalized: BooleanArray): Boolean {
        if (chars.size < MIN_ALPHA_NUM_SEQ) return false
        var found = false
        var i = 0
        while (i < chars.size - 1) {
            val c0 = toAsciiLower(chars[i])
            if (!isAsciiAlphaNum(c0)) {
                i++
                continue
            }
            val c1 = toAsciiLower(chars[i + 1])
            val step = c1.code - c0.code
            if ((step == 1 || step == -1) && sameAlphaOrDigitClass(c0, c1)) {
                var end = i + 2
                while (end < chars.size) {
                    val prev = toAsciiLower(chars[end - 1])
                    val curr = toAsciiLower(chars[end])
                    if (sameAlphaOrDigitClass(prev, curr) && curr.code - prev.code == step) {
                        end++
                    } else {
                        break
                    }
                }
                if (end - i >= MIN_ALPHA_NUM_SEQ) {
                    found = true
                    for (k in (i + 1) until end) {
                        penalized[k] = true
                    }
                }
                i = end - 1
            } else {
                i++
            }
        }
        return found
    }

    private fun markKeyboardWalks(chars: CharArray, penalized: BooleanArray): Boolean {
        if (chars.size < MIN_KEYBOARD_WALK) return false
        var found = false
        for (row in KEYBOARD_ROWS) {
            var i = 0
            while (i <= chars.size - MIN_KEYBOARD_WALK) {
                val idx0 = indexOfLower(row, chars[i])
                if (idx0 < 0) {
                    i++
                    continue
                }
                val idx1 = indexOfLower(row, chars[i + 1])
                val dir = idx1 - idx0
                if (dir == 1 || dir == -1) {
                    var end = i + 2
                    var expectedIdx = idx1 + dir
                    while (end < chars.size && expectedIdx in row.indices &&
                        toAsciiLower(chars[end]) == row[expectedIdx]
                    ) {
                        end++
                        expectedIdx += dir
                    }
                    if (end - i >= MIN_KEYBOARD_WALK) {
                        found = true
                        for (k in (i + 1) until end) {
                            penalized[k] = true
                        }
                        i = end
                        continue
                    }
                }
                i++
            }
        }
        return found
    }

    private fun markCommonWeakPatterns(chars: CharArray, penalized: BooleanArray): Boolean {
        var found = false
        for (pattern in WEAK_SUBSTRINGS) {
            if (markSubstringMatches(chars, pattern, penalized)) {
                found = true
            }
        }
        for (cliche in SHORT_CLICHES) {
            if (chars.size <= cliche.size + 4 && markSubstringMatches(chars, cliche, penalized)) {
                found = true
            }
        }
        return found
    }

    private fun markSubstringMatches(
        haystack: CharArray,
        needleLower: CharArray,
        penalized: BooleanArray
    ): Boolean {
        if (needleLower.size > haystack.size) return false
        var matched = false
        for (start in 0..(haystack.size - needleLower.size)) {
            var allEqual = true
            for (j in needleLower.indices) {
                if (toAsciiLower(haystack[start + j]) != needleLower[j]) {
                    allEqual = false
                    break
                }
            }
            if (allEqual) {
                matched = true
                for (j in needleLower.indices) {
                    penalized[start + j] = true
                }
            }
        }
        return matched
    }

    private fun toAsciiLower(ch: Char): Char =
        if (ch in 'A'..'Z') (ch.code + 32).toChar() else ch

    private fun isAsciiAlphaNum(ch: Char): Boolean =
        ch in 'a'..'z' || ch in '0'..'9'

    private fun sameAlphaOrDigitClass(a: Char, b: Char): Boolean =
        (a in 'a'..'z' && b in 'a'..'z') || (a in '0'..'9' && b in '0'..'9')

    private fun indexOfLower(row: CharArray, ch: Char): Int {
        val lower = toAsciiLower(ch)
        for (i in row.indices) {
            if (row[i] == lower) return i
        }
        return -1
    }
}
