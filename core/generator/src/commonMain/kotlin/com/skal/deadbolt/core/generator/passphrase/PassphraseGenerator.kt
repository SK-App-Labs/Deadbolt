package com.skal.deadbolt.core.generator.passphrase

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.random.SecureRandomProvider
import com.skal.deadbolt.core.crypto.random.platformSecureRandom
import kotlin.math.log2

enum class PassphraseCasing {
    LOWERCASE,
    TITLE_CASE,
    UPPERCASE,
    RANDOM_WORD_UPPERCASE
}

data class PassphraseSpec(
    val wordCount: Int = DEFAULT_WORD_COUNT,
    val separator: Char? = '-',
    val casing: PassphraseCasing = PassphraseCasing.LOWERCASE,
    val includeNumber: Boolean = false
) {
    init {
        require(wordCount in MIN_WORD_COUNT..MAX_WORD_COUNT) {
            "Passphrase wordCount must be in $MIN_WORD_COUNT..$MAX_WORD_COUNT, got $wordCount"
        }
        if (separator != null) {
            require(separator.code in 0x20..0x7E) {
                "Passphrase separator must be a printable ASCII character (no control chars)."
            }
        }
    }

    companion object {
        const val MIN_WORD_COUNT: Int = 4
        const val MAX_WORD_COUNT: Int = 12
        const val DEFAULT_WORD_COUNT: Int = 6
    }
}

/**
 * Unbiased Diceware passphrase generator backed by [EffLargeWordlist] (7,776 words) and
 * `:core:crypto`'s [SecureRandomProvider]. Assembles the complete passphrase directly into a
 * zeroizable [CharArray] without ever allocating a combined plaintext [String].
 */
class PassphraseGenerator(
    private val random: SecureRandomProvider = platformSecureRandom(),
    private val wordlist: Wordlist = EffLargeWordlist
) {

    init {
        require(wordlist.size >= 2) {
            "Wordlist must contain at least 2 entries, got ${wordlist.size}"
        }
    }

    fun generate(spec: PassphraseSpec): SecretChars {
        val indices = IntArray(spec.wordCount)
        var outChars: CharArray? = null

        try {
            var totalLength = 0
            for (i in 0 until spec.wordCount) {
                val wordIdx = random.nextInt(wordlist.size)
                indices[i] = wordIdx
                totalLength += wordlist[wordIdx].length
            }

            val randomUpperWordIdx = if (spec.casing == PassphraseCasing.RANDOM_WORD_UPPERCASE) {
                random.nextInt(spec.wordCount)
            } else {
                -1
            }

            val digitWordIdx = if (spec.includeNumber) random.nextInt(spec.wordCount) else -1
            val digitChar = if (spec.includeNumber) ('0'.code + random.nextInt(10)).toChar() else '\u0000'

            if (spec.separator != null) {
                totalLength += (spec.wordCount - 1)
            }
            if (spec.includeNumber) {
                totalLength += 1
            }

            val chars = CharArray(totalLength)
            outChars = chars
            var cursor = 0

            for (i in 0 until spec.wordCount) {
                if (i > 0 && spec.separator != null) {
                    chars[cursor++] = spec.separator
                }
                val word = wordlist[indices[i]]
                val makeWordUpper = spec.casing == PassphraseCasing.UPPERCASE ||
                    (spec.casing == PassphraseCasing.RANDOM_WORD_UPPERCASE && i == randomUpperWordIdx)
                val makeTitleCase = spec.casing == PassphraseCasing.TITLE_CASE

                for (j in word.indices) {
                    val rawCh = word[j]
                    chars[cursor++] = when {
                        makeWordUpper -> toAsciiUpper(rawCh)
                        makeTitleCase && j == 0 -> toAsciiUpper(rawCh)
                        else -> toAsciiLower(rawCh)
                    }
                }
                if (i == digitWordIdx) {
                    chars[cursor++] = digitChar
                }
            }

            return SecretChars.adopt(chars)
        } catch (t: Throwable) {
            outChars?.fill('\u0000')
            throw t
        } finally {
            indices.fill(0)
        }
    }

    fun calculateEntropyBits(spec: PassphraseSpec): Double {
        var bits = spec.wordCount.toDouble() * log2(wordlist.size.toDouble())
        if (spec.casing == PassphraseCasing.RANDOM_WORD_UPPERCASE) {
            bits += log2(spec.wordCount.toDouble())
        }
        if (spec.includeNumber) {
            bits += log2(spec.wordCount.toDouble()) + log2(10.0)
        }
        return bits
    }

    private fun toAsciiUpper(ch: Char): Char =
        if (ch in 'a'..'z') (ch.code - 32).toChar() else ch

    private fun toAsciiLower(ch: Char): Char =
        if (ch in 'A'..'Z') (ch.code + 32).toChar() else ch
}
