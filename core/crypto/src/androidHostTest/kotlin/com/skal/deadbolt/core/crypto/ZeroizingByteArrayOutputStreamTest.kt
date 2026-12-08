package com.skal.deadbolt.core.crypto

import com.skal.deadbolt.core.crypto.memory.ZeroizingByteArrayOutputStream
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class ZeroizingByteArrayOutputStreamTest {

    @Test
    fun zerosPreviousBufferOnGrowthAndFinalBufferOnClose() {
        val stream = ZeroizingByteArrayOutputStream(initialCapacity = 32)
        val firstBuffer = stream.backingBufferReferenceForTest()

        val payload = ByteArray(128) { (it + 1).toByte() }
        stream.write(payload)

        // Old 32-byte buffer must be zeroed after growth reallocation
        assertTrue(firstBuffer.all { it == 0.toByte() })

        val finalBuffer = stream.backingBufferReferenceForTest()
        val copy = stream.toByteArray()
        assertContentEquals(payload, copy)

        stream.close()
        assertTrue(finalBuffer.all { it == 0.toByte() })
        assertFailsWith<IllegalStateException> { stream.toByteArray() }
        copy.fill(0)
    }
}
