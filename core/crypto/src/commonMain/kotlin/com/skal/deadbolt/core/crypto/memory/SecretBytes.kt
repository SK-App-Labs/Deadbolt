package com.skal.deadbolt.core.crypto.memory

import kotlin.concurrent.Volatile

/**
 * Memory-safe mutable-backing wrapper for sensitive byte material (DEKs, KEKs, seeds, raw secrets).
 *
 * - Owns a private [ByteArray] buffer that is zero-filled on [wipe] / [close].
 * - Rejects any read after destruction with [IllegalStateException].
 * - Never exposes raw bytes via [toString] or [hashCode].
 * - Uses [ConstantTime.constantTimeEquals] for equality checks.
 */
class SecretBytes private constructor(
    private val backing: ByteArray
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
     * Borrows the backing byte array for the duration of [block].
     * Callers MUST NOT retain, mutate, or leak the passed [ByteArray] reference.
     */
    fun <R> useBytes(block: (ByteArray) -> R): R {
        ensureAlive()
        return block(backing)
    }

    /**
     * Returns a freshly allocated copy of the secret bytes.
     * The caller is responsible for zeroing (`fill(0)`) the returned array after use.
     */
    fun copyBytes(): ByteArray {
        ensureAlive()
        return backing.copyOf()
    }

    /**
     * Overwrites every byte in the backing array with `0` and marks this container destroyed.
     * Safe to invoke multiple times.
     */
    fun wipe() {
        backing.fill(0)
        destroyed = true
    }

    override fun close() {
        wipe()
    }

    override fun toString(): String = "SecretBytes(REDACTED)"

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is SecretBytes) return false
        if (this.destroyed || other.destroyed) return false
        return ConstantTime.constantTimeEquals(this.backing, other.backing)
    }

    /**
     * Constant hashCode satisfies the [equals] contract without leaking secret content
     * or throwing after [close]. Secret containers must not be used as hash-map keys.
     */
    override fun hashCode(): Int = 0

    private fun ensureAlive() {
        if (destroyed) {
            throw IllegalStateException("SecretBytes has already been wiped/closed.")
        }
    }

    companion object {
        /**
         * Wraps a defensive copy of [source]. The caller remains responsible for wiping [source].
         */
        fun wrapCopy(source: ByteArray): SecretBytes = SecretBytes(source.copyOf())

        /**
         * Takes ownership of [source] without copying. The caller MUST NOT retain or mutate
         * [source] after calling [adopt]; [close] will zero [source] in place.
         */
        fun adopt(source: ByteArray): SecretBytes = SecretBytes(source)

        fun empty(): SecretBytes = SecretBytes(ByteArray(0))
    }
}
