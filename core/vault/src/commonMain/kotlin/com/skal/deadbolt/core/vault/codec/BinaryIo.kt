package com.skal.deadbolt.core.vault.codec

import com.skal.deadbolt.core.vault.VaultFormatException

/**
 * Minimal little-endian binary reader and expandable writer for KDBX 4 binary structures.
 */
internal class LittleEndianReader(
    private val data: ByteArray,
    startOffset: Int = 0
) {
    var position: Int = startOffset
        private set

    val remaining: Int
        get() = data.size - position

    fun requireRemaining(count: Int, context: String = "binary stream") {
        if (count < 0 || count > remaining) {
            throw VaultFormatException("Unexpected EOF while reading $context (need $count bytes, have $remaining).")
        }
    }

    fun readByte(): Byte {
        requireRemaining(1, "byte")
        return data[position++]
    }

    fun readUShortLE(): Int {
        requireRemaining(2, "uint16")
        val b0 = data[position++].toInt() and 0xFF
        val b1 = data[position++].toInt() and 0xFF
        return b0 or (b1 shl 8)
    }

    fun readIntLE(): Int {
        requireRemaining(4, "int32")
        val b0 = data[position++].toInt() and 0xFF
        val b1 = data[position++].toInt() and 0xFF
        val b2 = data[position++].toInt() and 0xFF
        val b3 = data[position++].toInt() and 0xFF
        return b0 or (b1 shl 8) or (b2 shl 16) or (b3 shl 24)
    }

    fun readUIntLE(): UInt = readIntLE().toUInt()

    fun readLongLE(): Long {
        requireRemaining(8, "int64")
        var result = 0L
        for (shift in 0 until 64 step 8) {
            result = result or ((data[position++].toLong() and 0xFFL) shl shift)
        }
        return result
    }

    fun readULongLE(): ULong = readLongLE().toULong()

    fun readBytes(count: Int): ByteArray {
        requireRemaining(count, "$count bytes")
        val out = data.copyOfRange(position, position + count)
        position += count
        return out
    }

    fun sliceFrom(startInclusive: Int, endExclusive: Int = position): ByteArray =
        data.copyOfRange(startInclusive, endExclusive)
}

internal class LittleEndianWriter(initialCapacity: Int = 256) : AutoCloseable {
    private var buffer = ByteArray(maxOf(16, initialCapacity))
    var size: Int = 0
        private set

    fun writeByte(value: Byte) {
        ensureCapacity(1)
        buffer[size++] = value
    }

    fun writeUShortLE(value: Int) {
        ensureCapacity(2)
        buffer[size++] = (value and 0xFF).toByte()
        buffer[size++] = ((value ushr 8) and 0xFF).toByte()
    }

    fun writeIntLE(value: Int) {
        ensureCapacity(4)
        buffer[size++] = (value and 0xFF).toByte()
        buffer[size++] = ((value ushr 8) and 0xFF).toByte()
        buffer[size++] = ((value ushr 16) and 0xFF).toByte()
        buffer[size++] = ((value ushr 24) and 0xFF).toByte()
    }

    fun writeUIntLE(value: UInt) = writeIntLE(value.toInt())

    fun writeLongLE(value: Long) {
        ensureCapacity(8)
        for (shift in 0 until 64 step 8) {
            buffer[size++] = ((value ushr shift) and 0xFFL).toByte()
        }
    }

    fun writeULongLE(value: ULong) = writeLongLE(value.toLong())

    fun writeBytes(bytes: ByteArray, offset: Int = 0, length: Int = bytes.size - offset) {
        if (length == 0) return
        ensureCapacity(length)
        bytes.copyInto(buffer, destinationOffset = size, startIndex = offset, endIndex = offset + length)
        size += length
    }

    fun toByteArray(): ByteArray = buffer.copyOf(size)

    fun wipe() {
        buffer.fill(0)
        size = 0
    }

    override fun close() {
        wipe()
    }

    private fun ensureCapacity(extra: Int) {
        val needed = size + extra
        if (needed <= buffer.size) return
        var newCap = buffer.size * 2
        while (newCap < needed) newCap *= 2
        val next = ByteArray(newCap)
        buffer.copyInto(next, 0, 0, size)
        buffer.fill(0)
        buffer = next
    }
}

internal fun Int.toLittleEndianBytes(): ByteArray = ByteArray(4).also { out ->
    out[0] = (this and 0xFF).toByte()
    out[1] = ((this ushr 8) and 0xFF).toByte()
    out[2] = ((this ushr 16) and 0xFF).toByte()
    out[3] = ((this ushr 24) and 0xFF).toByte()
}

internal fun Long.toLittleEndianBytes(): ByteArray = ByteArray(8).also { out ->
    for (i in 0 until 8) {
        out[i] = ((this ushr (i * 8)) and 0xFFL).toByte()
    }
}

internal fun ULong.toLittleEndianBytes(): ByteArray = toLong().toLittleEndianBytes()

internal fun ByteArray.readLongLEAt(offset: Int = 0): Long {
    var result = 0L
    for (i in 0 until 8) {
        result = result or ((this[offset + i].toLong() and 0xFFL) shl (i * 8))
    }
    return result
}
