package com.skal.deadbolt.core.crypto.envelope

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.random.SecureRandomProvider
import com.skal.deadbolt.core.crypto.random.platformSecureRandom

/**
 * 128-bit optional Secret Key (Emergency Kit format) encoded in unambiguous Crockford Base32
 * (excluding `I`, `L`, `O`, `U`) with a version prefix (`DB1`) and a 10-bit CRC-10 checksum.
 *
 * Wire/print format: `DB1-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`
 * - `DB1` = version 1 prefix (3 chars)
 * - 26 Base32 payload chars = 128 key bits + 2 zero pad bits
 * - 2 Base32 checksum chars = 10-bit CRC-10 (ITU-T polynomial `0x233`) over the 16 raw key bytes
 *
 * Operates exclusively on [SecretBytes] / [SecretChars] with zero immutable [String] allocations.
 */
object SecretKey128 {

    const val KEY_SIZE_BYTES: Int = 16
    private const val PAYLOAD_BASE32_CHARS: Int = 26
    private const val CHECKSUM_BASE32_CHARS: Int = 2
    private const val TOTAL_BASE32_CHARS: Int = PAYLOAD_BASE32_CHARS + CHECKSUM_BASE32_CHARS // 28
    private const val GROUP_SIZE: Int = 4
    private const val GROUP_COUNT: Int = TOTAL_BASE32_CHARS / GROUP_SIZE // 7
    private const val PREFIX_LEN: Int = 3 // "DB1"
    private const val FORMATTED_LEN: Int = PREFIX_LEN + (GROUP_COUNT * (GROUP_SIZE + 1)) // 38
    private const val CRC10_POLY: Int = 0x233

    private val ALPHABET: CharArray = charArrayOf(
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'A', 'B', 'C', 'D', 'E', 'F',
        'G', 'H', 'J', 'K', 'M', 'N', 'P', 'Q',
        'R', 'S', 'T', 'V', 'W', 'X', 'Y', 'Z'
    )

    fun generate(random: SecureRandomProvider = platformSecureRandom()): SecretBytes =
        random.nextSecretBytes(KEY_SIZE_BYTES)

    /**
     * Formats a 16-byte [SecretBytes] into a zeroizable [SecretChars] Emergency Kit code
     * (`DB1-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`).
     */
    fun format(secretKey: SecretBytes): SecretChars {
        require(secretKey.size == KEY_SIZE_BYTES) {
            "SecretKey128 must be exactly $KEY_SIZE_BYTES bytes, got ${secretKey.size}"
        }
        val base32 = CharArray(TOTAL_BASE32_CHARS)
        val formatted = CharArray(FORMATTED_LEN)
        try {
            secretKey.useBytes { keyBytes ->
                encodeBase32(keyBytes, base32)
                val crc = computeCrc10(keyBytes)
                base32[PAYLOAD_BASE32_CHARS] = ALPHABET[(crc ushr 5) and 0x1F]
                base32[PAYLOAD_BASE32_CHARS + 1] = ALPHABET[crc and 0x1F]
            }

            var outIdx = 0
            formatted[outIdx++] = 'D'
            formatted[outIdx++] = 'B'
            formatted[outIdx++] = '1'
            for (group in 0 until GROUP_COUNT) {
                formatted[outIdx++] = '-'
                val base = group * GROUP_SIZE
                for (offset in 0 until GROUP_SIZE) {
                    formatted[outIdx++] = base32[base + offset]
                }
            }
            return SecretChars.adopt(formatted)
        } catch (t: Throwable) {
            formatted.fill('\u0000')
            throw t
        } finally {
            base32.fill('\u0000')
        }
    }

    /**
     * Parses a user-entered Emergency Kit [SecretChars] (case-insensitive, ignoring hyphens and
     * whitespace) back into 16-byte [SecretBytes], validating version prefix, alphabet, pad bits,
     * and 10-bit CRC checksum without allocating any immutable [String].
     *
     * @throws IllegalArgumentException on any syntax, alphabet, length, or checksum failure.
     */
    fun parse(input: SecretChars): SecretBytes {
        val expectedCleanedLen = PREFIX_LEN + TOTAL_BASE32_CHARS // 31
        val cleaned = CharArray(expectedCleanedLen)
        val decoded = ByteArray(KEY_SIZE_BYTES)

        try {
            var count = 0
            input.useChars { raw ->
                for (ch in raw) {
                    if (ch == '-' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
                        continue
                    }
                    if (count >= expectedCleanedLen) {
                        throw IllegalArgumentException("Secret Key is longer than expected.")
                    }
                    cleaned[count++] = toAsciiUpper(ch)
                }
            }

            if (count != expectedCleanedLen) {
                throw IllegalArgumentException(
                    "Secret Key has invalid length: expected $expectedCleanedLen symbols (excluding hyphens/spaces), got $count."
                )
            }

            if (cleaned[0] != 'D' || cleaned[1] != 'B' || cleaned[2] != '1') {
                throw IllegalArgumentException("Unsupported Secret Key version prefix; expected 'DB1'.")
            }

            var bitBuffer = 0
            var bitsInBuffer = 0
            var outIdx = 0
            for (i in 0 until PAYLOAD_BASE32_CHARS) {
                val value = decodeCrockfordChar(cleaned[PREFIX_LEN + i])
                bitBuffer = (bitBuffer shl 5) or value
                bitsInBuffer += 5
                while (bitsInBuffer >= 8) {
                    bitsInBuffer -= 8
                    decoded[outIdx++] = ((bitBuffer ushr bitsInBuffer) and 0xFF).toByte()
                }
            }

            // 26 * 5 = 130 bits; 16 * 8 = 128 bits -> remaining 2 pad bits MUST be 0
            if (bitsInBuffer != 2 || (bitBuffer and 0x03) != 0) {
                throw IllegalArgumentException("Secret Key contains invalid padding bits.")
            }

            val checkHigh = decodeCrockfordChar(cleaned[PREFIX_LEN + PAYLOAD_BASE32_CHARS])
            val checkLow = decodeCrockfordChar(cleaned[PREFIX_LEN + PAYLOAD_BASE32_CHARS + 1])
            val expectedCrc = (checkHigh shl 5) or checkLow
            val actualCrc = computeCrc10(decoded)
            if (actualCrc != expectedCrc) {
                throw IllegalArgumentException("Secret Key checksum mismatch.")
            }

            return SecretBytes.adopt(decoded)
        } catch (t: Throwable) {
            decoded.fill(0)
            throw t
        } finally {
            cleaned.fill('\u0000')
        }
    }

    private fun encodeBase32(bytes: ByteArray, dest: CharArray) {
        var bitBuffer = 0
        var bitsInBuffer = 0
        var outIdx = 0
        for (b in bytes) {
            bitBuffer = (bitBuffer shl 8) or (b.toInt() and 0xFF)
            bitsInBuffer += 8
            while (bitsInBuffer >= 5) {
                bitsInBuffer -= 5
                dest[outIdx++] = ALPHABET[(bitBuffer ushr bitsInBuffer) and 0x1F]
            }
        }
        if (bitsInBuffer > 0) {
            dest[outIdx] = ALPHABET[(bitBuffer shl (5 - bitsInBuffer)) and 0x1F]
        }
    }

    private fun toAsciiUpper(ch: Char): Char =
        if (ch in 'a'..'z') (ch.code - 32).toChar() else ch

    private fun decodeCrockfordChar(ch: Char): Int = when (ch) {
        in '0'..'9' -> ch.code - '0'.code
        in 'A'..'H' -> 10 + (ch.code - 'A'.code)
        'J' -> 18
        'K' -> 19
        'M' -> 20
        'N' -> 21
        'P' -> 22
        'Q' -> 23
        'R' -> 24
        'S' -> 25
        'T' -> 26
        'V' -> 27
        'W' -> 28
        'X' -> 29
        'Y' -> 30
        'Z' -> 31
        else -> throw IllegalArgumentException("Secret Key contains an invalid Crockford Base32 character.")
    }

    private fun computeCrc10(bytes: ByteArray): Int {
        var crc = 0
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            for (bit in 7 downTo 0) {
                val msb = (crc ushr 9) and 1
                val inBit = (v ushr bit) and 1
                crc = (crc shl 1) and 0x3FF
                if ((msb xor inBit) != 0) {
                    crc = crc xor CRC10_POLY
                }
            }
        }
        return crc and 0x3FF
    }
}
