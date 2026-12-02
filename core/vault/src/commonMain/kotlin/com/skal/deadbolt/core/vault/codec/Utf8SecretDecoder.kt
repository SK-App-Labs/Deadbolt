package com.skal.deadbolt.core.vault.codec

import com.skal.deadbolt.core.crypto.memory.SecretChars

/**
 * Decodes UTF-8 bytes directly into a zeroizable [SecretChars] without allocating any
 * immutable [String] on the heap.
 *
 * Mirrors [SecretChars.toUtf8SecretBytes] with full 1/2/3/4-byte UTF-8 and UTF-16 surrogate
 * pair handling, replacing invalid byte sequences with U+FFFD.
 */
object Utf8SecretDecoder {

    private const val REPLACEMENT_CHAR = '\uFFFD'

    fun decodeToSecretChars(utf8: ByteArray): SecretChars {
        if (utf8.isEmpty()) return SecretChars.empty()
        val temp = CharArray(utf8.size)
        var outIdx = 0
        var i = 0

        try {
            while (i < utf8.size) {
                val b0 = utf8[i].toInt() and 0xFF
                when {
                    b0 <= 0x7F -> {
                        temp[outIdx++] = b0.toChar()
                        i += 1
                    }

                    b0 in 0xC2..0xDF -> {
                        if (i + 1 < utf8.size) {
                            val b1 = utf8[i + 1].toInt() and 0xFF
                            if ((b1 and 0xC0) == 0x80) {
                                val cp = ((b0 and 0x1F) shl 6) or (b1 and 0x3F)
                                temp[outIdx++] = cp.toChar()
                                i += 2
                            } else {
                                temp[outIdx++] = REPLACEMENT_CHAR
                                i += 1
                            }
                        } else {
                            temp[outIdx++] = REPLACEMENT_CHAR
                            i += 1
                        }
                    }

                    b0 in 0xE0..0xEF -> {
                        if (i + 2 < utf8.size) {
                            val b1 = utf8[i + 1].toInt() and 0xFF
                            val b2 = utf8[i + 2].toInt() and 0xFF
                            val validB1 = when (b0) {
                                0xE0 -> b1 in 0xA0..0xBF
                                0xED -> b1 in 0x80..0x9F
                                else -> (b1 and 0xC0) == 0x80
                            }
                            if (validB1 && (b2 and 0xC0) == 0x80) {
                                val cp = ((b0 and 0x0F) shl 12) or
                                    ((b1 and 0x3F) shl 6) or
                                    (b2 and 0x3F)
                                temp[outIdx++] = cp.toChar()
                                i += 3
                            } else {
                                temp[outIdx++] = REPLACEMENT_CHAR
                                i += 1
                            }
                        } else {
                            temp[outIdx++] = REPLACEMENT_CHAR
                            i += 1
                        }
                    }

                    b0 in 0xF0..0xF4 -> {
                        if (i + 3 < utf8.size) {
                            val b1 = utf8[i + 1].toInt() and 0xFF
                            val b2 = utf8[i + 2].toInt() and 0xFF
                            val b3 = utf8[i + 3].toInt() and 0xFF
                            val validB1 = when (b0) {
                                0xF0 -> b1 in 0x90..0xBF
                                0xF4 -> b1 in 0x80..0x8F
                                else -> (b1 and 0xC0) == 0x80
                            }
                            if (validB1 && (b2 and 0xC0) == 0x80 && (b3 and 0xC0) == 0x80) {
                                val cp = ((b0 and 0x07) shl 18) or
                                    ((b1 and 0x3F) shl 12) or
                                    ((b2 and 0x3F) shl 6) or
                                    (b3 and 0x3F)
                                val offset = cp - 0x10000
                                temp[outIdx++] = (0xD800 + (offset ushr 10)).toChar()
                                temp[outIdx++] = (0xDC00 + (offset and 0x3FF)).toChar()
                                i += 4
                            } else {
                                temp[outIdx++] = REPLACEMENT_CHAR
                                i += 1
                            }
                        } else {
                            temp[outIdx++] = REPLACEMENT_CHAR
                            i += 1
                        }
                    }

                    else -> {
                        temp[outIdx++] = REPLACEMENT_CHAR
                        i += 1
                    }
                }
            }

            val exact = temp.copyOf(outIdx)
            return SecretChars.adopt(exact)
        } finally {
            temp.fill('\u0000')
        }
    }
}
