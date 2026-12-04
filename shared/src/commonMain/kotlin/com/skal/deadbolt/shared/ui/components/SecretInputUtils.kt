package com.skal.deadbolt.shared.ui.components

import androidx.compose.foundation.text.input.TextFieldState
import com.skal.deadbolt.core.crypto.memory.SecretChars

/**
 * Extracts characters from Compose's mutable [TextFieldState] directly into a zeroizable
 * [SecretChars] buffer without calling `.toString()`.
 */
fun TextFieldState.extractSecretChars(clearAfter: Boolean = false): SecretChars {
    val sequence = text
    val chars = CharArray(sequence.length) { idx -> sequence[idx] }
    if (clearAfter) {
        wipeAndClear()
    }
    return SecretChars.adopt(chars)
}

/**
 * Populates [TextFieldState] directly from a [CharArray] without allocating an immutable [String].
 */
fun TextFieldState.replaceFromCharArray(chars: CharArray) {
    val seq = CharArraySequence(chars)
    edit {
        replace(0, length, seq)
    }
}

/**
 * Overwrites existing characters inside [TextFieldState] before clearing them.
 */
fun TextFieldState.wipeAndClear() {
    edit {
        val len = length
        if (len > 0) {
            for (i in 0 until len) {
                replace(i, i + 1, "\u0000")
            }
            replace(0, length, "")
        }
    }
}

/**
 * Constant-time comparison between two [TextFieldState] buffers without allocating [String]s.
 */
fun TextFieldState.contentEqualsSecret(other: TextFieldState): Boolean {
    val a = extractSecretChars(clearAfter = false)
    val b = other.extractSecretChars(clearAfter = false)
    return try {
        a == b
    } finally {
        a.close()
        b.close()
    }
}

/**
 * Constant-time comparison between a [CharSequence] (e.g., `TextFieldState.text`) and a [SecretChars]
 * without allocating immutable [String]s.
 */
fun CharSequence.contentEqualsSecretChars(other: SecretChars): Boolean {
    if (other.isDestroyed || length != other.size) return false
    return other.useChars { chars ->
        var diff = 0
        for (i in chars.indices) {
            diff = diff or (this[i].code xor chars[i].code)
        }
        diff == 0
    }
}

private class CharArraySequence(
    private val chars: CharArray,
    private val start: Int = 0,
    private val end: Int = chars.size
) : CharSequence {
    override val length: Int get() = end - start
    override fun get(index: Int): Char = chars[start + index]
    override fun subSequence(startIndex: Int, endIndex: Int): CharSequence =
        CharArraySequence(chars, start + startIndex, start + endIndex)
}
