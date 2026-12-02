package com.skal.deadbolt.core.vault.codec

import com.skal.deadbolt.core.vault.VaultFormatException

/**
 * Pure-Kotlin RFC 4648 Base64 codec supporting both [String] and wipeable [CharArray] paths.
 */
object VaultBase64 {

    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

    private val DECODE_TABLE = IntArray(128) { -1 }.apply {
        for (i in ALPHABET.indices) {
            this[ALPHABET[i].code] = i
        }
    }

    fun encode(bytes: ByteArray): String {
        if (bytes.isEmpty()) return ""
        val out = CharArray(((bytes.size + 2) / 3) * 4)
        var inIdx = 0
        var outIdx = 0
        while (inIdx < bytes.size) {
            val b0 = bytes[inIdx++].toInt() and 0xFF
            val hasB1 = inIdx < bytes.size
            val b1 = if (hasB1) bytes[inIdx++].toInt() and 0xFF else 0
            val hasB2 = inIdx < bytes.size
            val b2 = if (hasB2) bytes[inIdx++].toInt() and 0xFF else 0

            val triple = (b0 shl 16) or (b1 shl 8) or b2
            out[outIdx++] = ALPHABET[(triple ushr 18) and 0x3F]
            out[outIdx++] = ALPHABET[(triple ushr 12) and 0x3F]
            out[outIdx++] = if (hasB1) ALPHABET[(triple ushr 6) and 0x3F] else '='
            out[outIdx++] = if (hasB2) ALPHABET[triple and 0x3F] else '='
        }
        return out.concatToString()
    }

    fun decode(input: String): ByteArray {
        val chars = CharArray(input.length) { input[it] }
        return try {
            decodeChars(chars)
        } finally {
            chars.fill('\u0000')
        }
    }

    fun decodeChars(chars: CharArray): ByteArray {
        // Count non-whitespace Base64 characters
        var cleanCount = 0
        for (ch in chars) {
            if (!isAsciiWhitespace(ch)) cleanCount++
        }
        if (cleanCount == 0) return ByteArray(0)
        if (cleanCount % 4 != 0) {
            throw VaultFormatException("Invalid Base64 length: $cleanCount")
        }

        val cleaned = CharArray(cleanCount)
        try {
            var pos = 0
            for (ch in chars) {
                if (!isAsciiWhitespace(ch)) {
                    cleaned[pos++] = ch
                }
            }

            var padding = 0
            if (cleaned[cleanCount - 1] == '=') padding++
            if (cleaned[cleanCount - 2] == '=') padding++

            val outLen = (cleanCount / 4) * 3 - padding
            val out = ByteArray(outLen)
            var outIdx = 0
            var i = 0

            try {
                while (i < cleanCount) {
                    val c0 = decodeChar(cleaned[i])
                    val c1 = decodeChar(cleaned[i + 1])
                    val ch2 = cleaned[i + 2]
                    val ch3 = cleaned[i + 3]

                    val isLastGroup = (i + 4 == cleanCount)
                    val c2 = if (ch2 == '=') {
                        if (!isLastGroup || ch3 != '=') {
                            throw VaultFormatException("Invalid Base64 padding.")
                        }
                        0
                    } else {
                        decodeChar(ch2)
                    }
                    val c3 = if (ch3 == '=') {
                        if (!isLastGroup) {
                            throw VaultFormatException("Invalid Base64 padding.")
                        }
                        0
                    } else {
                        decodeChar(ch3)
                    }

                    val triple = (c0 shl 18) or (c1 shl 12) or (c2 shl 6) or c3
                    out[outIdx++] = ((triple ushr 16) and 0xFF).toByte()
                    if (ch2 != '=') {
                        out[outIdx++] = ((triple ushr 8) and 0xFF).toByte()
                    }
                    if (ch3 != '=') {
                        out[outIdx++] = (triple and 0xFF).toByte()
                    }
                    i += 4
                }
                return out
            } catch (t: Throwable) {
                out.fill(0)
                throw t
            }
        } finally {
            cleaned.fill('\u0000')
        }
    }

    private fun decodeChar(ch: Char): Int {
        val code = ch.code
        if (code < 0 || code >= DECODE_TABLE.size) {
            throw VaultFormatException("Invalid Base64 character.")
        }
        val value = DECODE_TABLE[code]
        if (value < 0) {
            throw VaultFormatException("Invalid Base64 character.")
        }
        return value
    }

    private fun isAsciiWhitespace(ch: Char): Boolean =
        ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n'
}
