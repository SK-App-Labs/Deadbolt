package com.skal.deadbolt.core.crypto.totp

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars

/**
 * Memory-safe RFC 4648 Base32 decoder operating directly on [CharArray] / [SecretChars]
 * without allocating immutable [String] instances.
 *
 * Accepts uppercase/lowercase `A-Z`, `2-7`, ignores ASCII whitespace and hyphens, and permits
 * optional trailing `=` padding (common in authenticator setup keys and `otpauth://` URIs).
 */
object Base32Codec {

    fun decode(input: SecretChars): SecretBytes = input.useChars { chars ->
        decode(chars, 0, chars.size)
    }

    fun decode(
        chars: CharArray,
        startIndex: Int = 0,
        endIndex: Int = chars.size
    ): SecretBytes {
        require(startIndex in 0..endIndex && endIndex <= chars.size) {
            "Invalid slice [$startIndex, $endIndex) for CharArray of size ${chars.size}."
        }

        // First pass: count valid Base32 symbols and validate syntax
        var symbolCount = 0
        var seenPadding = false
        for (i in startIndex until endIndex) {
            val ch = chars[i]
            if (isIgnorableSeparator(ch)) continue
            if (ch == '=') {
                seenPadding = true
                continue
            }
            if (seenPadding) {
                throw IllegalArgumentException("Invalid Base32 input: data character after '=' padding.")
            }
            if (decodeSymbol(ch) < 0) {
                throw IllegalArgumentException("Invalid Base32 character in TOTP secret.")
            }
            symbolCount++
        }

        if (symbolCount == 0) {
            throw IllegalArgumentException("Base32 TOTP secret cannot be empty.")
        }
        // RFC 4648: 1, 3, or 6 trailing Base32 symbols cannot encode a whole byte
        val rem = symbolCount % 8
        if (rem == 1 || rem == 3 || rem == 6) {
            throw IllegalArgumentException("Invalid Base32 secret length ($symbolCount symbols).")
        }

        val outLen = (symbolCount * 5) / 8
        if (outLen == 0) {
            throw IllegalArgumentException("Decoded Base32 TOTP secret cannot be empty.")
        }

        val out = ByteArray(outLen)
        var bitBuffer = 0
        var bitsLeft = 0
        var outIndex = 0

        try {
            for (i in startIndex until endIndex) {
                val ch = chars[i]
                if (isIgnorableSeparator(ch) || ch == '=') continue
                val value = decodeSymbol(ch)
                bitBuffer = (bitBuffer shl 5) or value
                bitsLeft += 5
                if (bitsLeft >= 8) {
                    bitsLeft -= 8
                    out[outIndex++] = ((bitBuffer ushr bitsLeft) and 0xFF).toByte()
                }
            }
            return SecretBytes.adopt(out)
        } catch (t: Throwable) {
            out.fill(0)
            throw t
        }
    }

    private fun isIgnorableSeparator(ch: Char): Boolean =
        ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '-'

    private fun decodeSymbol(ch: Char): Int = when (ch) {
        in 'A'..'Z' -> ch.code - 'A'.code
        in 'a'..'z' -> ch.code - 'a'.code
        in '2'..'7' -> 26 + (ch.code - '2'.code)
        else -> -1
    }
}
