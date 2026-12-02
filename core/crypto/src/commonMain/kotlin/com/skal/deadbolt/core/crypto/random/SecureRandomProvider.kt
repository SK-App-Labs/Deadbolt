package com.skal.deadbolt.core.crypto.random

import com.skal.deadbolt.core.crypto.memory.SecretBytes

/**
 * OS-backed Cryptographically Secure Pseudorandom Number Generator (CSPRNG).
 * Never backed by `kotlin.random.Random` or `java.util.Random`.
 */
interface SecureRandomProvider {

    /**
     * Generates [size] cryptographically random bytes.
     * @throws IllegalArgumentException if [size] < 0.
     */
    fun nextBytes(size: Int): ByteArray

    /**
     * Generates [size] cryptographically random bytes wrapped in a zeroizable [SecretBytes].
     * @throws IllegalArgumentException if [size] < 0.
     */
    fun nextSecretBytes(size: Int): SecretBytes

    /**
     * Returns a uniformly distributed random integer in `[0, bound)` using unbiased rejection
     * sampling (never raw modulo reduction).
     * @throws IllegalArgumentException if [bound] <= 0.
     */
    fun nextInt(bound: Int): Int
}

/**
 * Shared base implementation providing strict validation and unbiased 32-bit rejection sampling.
 */
abstract class BaseSecureRandomProvider : SecureRandomProvider {

    protected abstract fun fillPlatformBytes(destination: ByteArray)

    final override fun nextBytes(size: Int): ByteArray {
        require(size >= 0) { "Requested random byte size must be non-negative, got $size" }
        if (size == 0) return ByteArray(0)
        val buffer = ByteArray(size)
        try {
            fillPlatformBytes(buffer)
            return buffer
        } catch (t: Throwable) {
            buffer.fill(0)
            throw t
        }
    }

    final override fun nextSecretBytes(size: Int): SecretBytes =
        SecretBytes.adopt(nextBytes(size))

    final override fun nextInt(bound: Int): Int {
        require(bound > 0) { "Random bound must be positive, got $bound" }
        if (bound == 1) return 0

        val totalSpace = 1UL shl 32
        val uBound = bound.toULong()
        val threshold = totalSpace - (totalSpace % uBound)
        val scratch = ByteArray(4)

        try {
            while (true) {
                fillPlatformBytes(scratch)
                val sample =
                    ((scratch[0].toULong() and 0xFFUL) shl 24) or
                        ((scratch[1].toULong() and 0xFFUL) shl 16) or
                        ((scratch[2].toULong() and 0xFFUL) shl 8) or
                        (scratch[3].toULong() and 0xFFUL)
                if (sample < threshold) {
                    return (sample % uBound).toInt()
                }
            }
        } finally {
            scratch.fill(0)
        }
    }
}

expect fun platformSecureRandom(): SecureRandomProvider
