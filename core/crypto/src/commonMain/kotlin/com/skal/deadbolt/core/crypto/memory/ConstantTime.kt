package com.skal.deadbolt.core.crypto.memory

/**
 * Constant-time comparison helpers to prevent timing side-channel leaks when comparing
 * MACs, digests, authentication tags, or key material.
 */
object ConstantTime {

    /**
     * Compares two [ByteArray] instances without short-circuiting on content differences.
     */
    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        var diff = a.size xor b.size
        val maxLen = maxOf(a.size, b.size)
        for (i in 0 until maxLen) {
            val byteA = if (i < a.size) a[i].toInt() and 0xFF else 0
            val byteB = if (i < b.size) b[i].toInt() and 0xFF else 0
            diff = diff or (byteA xor byteB)
        }
        return diff == 0
    }

    /**
     * Compares two [CharArray] instances without short-circuiting on content differences.
     */
    fun constantTimeEquals(a: CharArray, b: CharArray): Boolean {
        var diff = a.size xor b.size
        val maxLen = maxOf(a.size, b.size)
        for (i in 0 until maxLen) {
            val charA = if (i < a.size) a[i].code else 0
            val charB = if (i < b.size) b[i].code else 0
            diff = diff or (charA xor charB)
        }
        return diff == 0
    }
}
