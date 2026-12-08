package com.skal.deadbolt.core.crypto.memory

import java.io.OutputStream

/**
 * Memory-hygienic drop-in replacement for [java.io.ByteArrayOutputStream] that zero-fills
 * abandoned backing buffers on every capacity growth reallocation as well as on [reset] / [close].
 */
class ZeroizingByteArrayOutputStream(
    initialCapacity: Int = 256
) : OutputStream(), AutoCloseable {

    init {
        require(initialCapacity >= 0) { "initialCapacity must be non-negative, got $initialCapacity" }
    }

    private var buf: ByteArray = ByteArray(maxOf(32, initialCapacity))
    private var count: Int = 0
    private var closed: Boolean = false

    val size: Int
        get() {
            ensureOpen()
            return count
        }

    override fun write(b: Int) {
        ensureOpen()
        ensureCapacity(count + 1)
        buf[count++] = b.toByte()
    }

    override fun write(b: ByteArray, off: Int, len: Int) {
        ensureOpen()
        require(off >= 0 && len >= 0 && off <= b.size - len) {
            "Invalid offset/length ($off, $len) for array of size ${b.size}."
        }
        if (len == 0) return
        ensureCapacity(count + len)
        b.copyInto(buf, destinationOffset = count, startIndex = off, endIndex = off + len)
        count += len
    }

    /**
     * Returns a freshly sized copy of the accumulated bytes.
     * The caller is responsible for zeroing the returned array (or adopting it into [SecretBytes]).
     */
    fun toByteArray(): ByteArray {
        ensureOpen()
        return buf.copyOf(count)
    }

    fun reset() {
        ensureOpen()
        buf.fill(0, 0, count)
        count = 0
    }

    override fun close() {
        if (!closed) {
            buf.fill(0)
            count = 0
            closed = true
        }
    }

    internal fun backingBufferReferenceForTest(): ByteArray = buf

    private fun ensureOpen() {
        if (closed) {
            throw IllegalStateException("ZeroizingByteArrayOutputStream is already closed.")
        }
    }

    private fun ensureCapacity(minCapacity: Int) {
        if (minCapacity <= buf.size) return
        var newCapacity = buf.size shl 1
        if (newCapacity < minCapacity) {
            newCapacity = minCapacity
        }
        if (newCapacity < 0) {
            throw OutOfMemoryError("Requested buffer capacity overflow.")
        }
        val old = buf
        val next = ByteArray(newCapacity)
        old.copyInto(next, destinationOffset = 0, startIndex = 0, endIndex = count)
        old.fill(0)
        buf = next
    }
}
