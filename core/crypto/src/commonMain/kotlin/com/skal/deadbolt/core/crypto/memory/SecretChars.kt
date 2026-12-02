package com.skal.deadbolt.core.crypto.memory

import kotlin.concurrent.Volatile

/**
 * Memory-safe mutable-backing wrapper for sensitive character material (Master Passwords,
 * Emergency Kit Secret Keys, passphrases).
 *
 * Never allocates immutable [String] instances when converting to UTF-8 bytes.
 */
class SecretChars private constructor(
    private val backing: CharArray
) : AutoCloseable {

    @Volatile
    private var destroyed: Boolean = false

    val isDestroyed: Boolean
        get() = destroyed

    val size: Int
        get() {
            ensureAlive()
            return backing.size
        }

    /**
     * Borrows the backing [CharArray] for the duration of [block].
     * Callers MUST NOT retain, mutate, or leak the passed reference.
     */
    fun <R> useChars(block: (CharArray) -> R): R {
        ensureAlive()
        return block(backing)
    }

    /**
     * Returns a freshly allocated copy of the secret chars.
     * The caller is responsible for zeroing (`fill('\u0000')`) the returned array after use.
     */
    fun copyChars(): CharArray {
        ensureAlive()
        return backing.copyOf()
    }

    /**
     * Manually encodes the UTF-16 [CharArray] into UTF-8 [SecretBytes] without ever allocating
     * an immutable [String]. Properly encodes ASCII, BMP (2-byte and 3-byte) characters,
     * supplementary Unicode surrogate pairs (4-byte UTF-8), and replaces unpaired surrogates
     * with U+FFFD (`EF BF BD`).
     */
    fun toUtf8SecretBytes(): SecretBytes {
        ensureAlive()
        val utf8Length = computeUtf8ByteLength(backing)
        val out = ByteArray(utf8Length)
        var outIndex = 0
        var i = 0

        try {
            while (i < backing.size) {
                val ch = backing[i]
                val code = ch.code
                when {
                    code <= 0x7F -> {
                        out[outIndex++] = code.toByte()
                        i++
                    }

                    code <= 0x7FF -> {
                        out[outIndex++] = (0xC0 or (code ushr 6)).toByte()
                        out[outIndex++] = (0x80 or (code and 0x3F)).toByte()
                        i++
                    }

                    ch.isHighSurrogate() && i + 1 < backing.size && backing[i + 1].isLowSurrogate() -> {
                        val high = code - 0xD800
                        val low = backing[i + 1].code - 0xDC00
                        val codePoint = 0x10000 + ((high shl 10) or low)
                        out[outIndex++] = (0xF0 or (codePoint ushr 18)).toByte()
                        out[outIndex++] = (0x80 or ((codePoint ushr 12) and 0x3F)).toByte()
                        out[outIndex++] = (0x80 or ((codePoint ushr 6) and 0x3F)).toByte()
                        out[outIndex++] = (0x80 or (codePoint and 0x3F)).toByte()
                        i += 2
                    }

                    ch.isSurrogate() -> {
                        // Unpaired surrogate -> U+FFFD replacement character
                        out[outIndex++] = 0xEF.toByte()
                        out[outIndex++] = 0xBF.toByte()
                        out[outIndex++] = 0xBD.toByte()
                        i++
                    }

                    else -> {
                        out[outIndex++] = (0xE0 or (code ushr 12)).toByte()
                        out[outIndex++] = (0x80 or ((code ushr 6) and 0x3F)).toByte()
                        out[outIndex++] = (0x80 or (code and 0x3F)).toByte()
                        i++
                    }
                }
            }
            return SecretBytes.adopt(out)
        } catch (t: Throwable) {
            out.fill(0)
            throw t
        }
    }

    /**
     * Overwrites every char in the backing array with `'\u0000'` and marks this container destroyed.
     * Safe to invoke multiple times.
     */
    fun wipe() {
        backing.fill('\u0000')
        destroyed = true
    }

    override fun close() {
        wipe()
    }

    override fun toString(): String = "SecretChars(REDACTED)"

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is SecretChars) return false
        if (this.destroyed || other.destroyed) return false
        return ConstantTime.constantTimeEquals(this.backing, other.backing)
    }

    override fun hashCode(): Int = 0

    private fun ensureAlive() {
        if (destroyed) {
            throw IllegalStateException("SecretChars has already been wiped/closed.")
        }
    }

    companion object {
        fun wrapCopy(source: CharArray): SecretChars = SecretChars(source.copyOf())

        fun adopt(source: CharArray): SecretChars = SecretChars(source)

        fun empty(): SecretChars = SecretChars(CharArray(0))

        private fun computeUtf8ByteLength(chars: CharArray): Int {
            var length = 0
            var i = 0
            while (i < chars.size) {
                val ch = chars[i]
                val code = ch.code
                when {
                    code <= 0x7F -> {
                        length += 1
                        i++
                    }

                    code <= 0x7FF -> {
                        length += 2
                        i++
                    }

                    ch.isHighSurrogate() && i + 1 < chars.size && chars[i + 1].isLowSurrogate() -> {
                        length += 4
                        i += 2
                    }

                    ch.isSurrogate() -> {
                        length += 3
                        i++
                    }

                    else -> {
                        length += 3
                        i++
                    }
                }
            }
            return length
        }
    }
}
