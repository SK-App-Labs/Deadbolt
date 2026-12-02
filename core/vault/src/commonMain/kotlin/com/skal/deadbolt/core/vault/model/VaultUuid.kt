package com.skal.deadbolt.core.vault.model

import com.skal.deadbolt.core.crypto.random.SecureRandomProvider
import com.skal.deadbolt.core.crypto.random.platformSecureRandom
import com.skal.deadbolt.core.vault.VaultFormatException
import com.skal.deadbolt.core.vault.codec.VaultBase64

/**
 * Strongly-typed 16-byte KDBX UUID wrapper.
 * Always generated via CSPRNG ([SecureRandomProvider]) — never `kotlin.random.Random`.
 */
class VaultUuid private constructor(
    private val raw: ByteArray
) {
    fun toByteArray(): ByteArray = raw.copyOf()

    fun toBase64(): String = VaultBase64.encode(raw)

    fun isZero(): Boolean = raw.all { it == 0.toByte() }

    /**
     * Formats as canonical hyphenated lowercase UUID string (`8-4-4-4-12`).
     */
    fun toHyphenatedString(): String {
        val sb = StringBuilder(36)
        for (i in raw.indices) {
            if (i == 4 || i == 6 || i == 8 || i == 10) sb.append('-')
            val v = raw[i].toInt() and 0xFF
            sb.append(HEX_CHARS[v ushr 4])
            sb.append(HEX_CHARS[v and 0x0F])
        }
        return sb.toString()
    }

    /**
     * Formats as 32-char lowercase hex string without hyphens.
     */
    fun toHexString(): String {
        val out = CharArray(32)
        for (i in raw.indices) {
            val v = raw[i].toInt() and 0xFF
            out[i * 2] = HEX_CHARS[v ushr 4]
            out[i * 2 + 1] = HEX_CHARS[v and 0x0F]
        }
        return out.concatToString()
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is VaultUuid) return false
        return raw.contentEquals(other.raw)
    }

    override fun hashCode(): Int = raw.contentHashCode()

    override fun toString(): String = toHyphenatedString()

    companion object {
        const val SIZE_BYTES: Int = 16
        private const val HEX_CHARS = "0123456789abcdef"

        val ZERO: VaultUuid = VaultUuid(ByteArray(SIZE_BYTES))

        fun random(random: SecureRandomProvider = platformSecureRandom()): VaultUuid {
            val bytes = random.nextBytes(SIZE_BYTES)
            // Set RFC 4122 version 4 and variant bits for standard UUIDv4 interoperability
            bytes[6] = ((bytes[6].toInt() and 0x0F) or 0x40).toByte()
            bytes[8] = ((bytes[8].toInt() and 0x3F) or 0x80).toByte()
            return VaultUuid(bytes)
        }

        fun fromBytes(bytes: ByteArray): VaultUuid {
            if (bytes.size != SIZE_BYTES) {
                throw VaultFormatException("VaultUuid requires exactly $SIZE_BYTES bytes, got ${bytes.size}.")
            }
            return VaultUuid(bytes.copyOf())
        }

        fun fromBase64(encoded: String): VaultUuid = fromBytes(VaultBase64.decode(encoded.trim()))

        fun fromHex(hex: String): VaultUuid {
            val clean = hex.replace("-", "").trim()
            if (clean.length != 32) {
                throw VaultFormatException("VaultUuid hex must be 32 hex characters, got ${clean.length}.")
            }
            val bytes = ByteArray(SIZE_BYTES)
            for (i in 0 until SIZE_BYTES) {
                val hi = hexNibble(clean[i * 2])
                val lo = hexNibble(clean[i * 2 + 1])
                bytes[i] = ((hi shl 4) or lo).toByte()
            }
            return VaultUuid(bytes)
        }

        private fun hexNibble(ch: Char): Int = when (ch) {
            in '0'..'9' -> ch.code - '0'.code
            in 'a'..'f' -> 10 + (ch.code - 'a'.code)
            in 'A'..'F' -> 10 + (ch.code - 'A'.code)
            else -> throw VaultFormatException("Invalid hex character in VaultUuid.")
        }
    }
}
