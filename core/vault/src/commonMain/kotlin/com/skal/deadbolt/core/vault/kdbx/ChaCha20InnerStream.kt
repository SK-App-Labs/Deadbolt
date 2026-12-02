package com.skal.deadbolt.core.vault.kdbx

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.primitives.DigestProvider
import com.skal.deadbolt.core.crypto.primitives.StreamBlockCipher
import com.skal.deadbolt.core.crypto.primitives.platformDigestProvider
import com.skal.deadbolt.core.crypto.primitives.platformStreamBlockCipher

/**
 * Continuous KDBX 4 inner protected stream (`InnerRandomStreamID = 3`, RFC 7539 / RFC 8439 ChaCha20).
 *
 * Wraps `:core:crypto`'s [StreamBlockCipher.xorChaCha20] with a continuous 64-byte keystream
 * block buffer (`counter = 0, 1, 2, ...`) so sequential `<Value Protected="True">` elements
 * consume an unbroken keystream without duplicating ChaCha20 crypto logic.
 */
class ChaCha20InnerStream private constructor(
    private val key: SecretBytes,
    private val nonce: ByteArray,
    private val cipher: StreamBlockCipher
) : AutoCloseable {

    private var blockCounter: Int = 0
    private val keystreamBlock = ByteArray(BLOCK_SIZE)
    private var blockOffset: Int = BLOCK_SIZE // Forces block 0 generation on first use
    private var closed: Boolean = false

    fun process(input: ByteArray): ByteArray {
        check(!closed) { "ChaCha20InnerStream has been closed." }
        if (input.isEmpty()) return ByteArray(0)

        val output = ByteArray(input.size)
        for (i in input.indices) {
            if (blockOffset >= BLOCK_SIZE) {
                refillBlock()
            }
            output[i] = (input[i].toInt() xor keystreamBlock[blockOffset++].toInt()).toByte()
        }
        return output
    }

    private fun refillBlock() {
        val zeros = ByteArray(BLOCK_SIZE)
        val generated = cipher.xorChaCha20(
            key = key,
            nonce = nonce,
            input = zeros,
            initialCounter = blockCounter++
        )
        try {
            generated.copyInto(keystreamBlock)
            blockOffset = 0
        } finally {
            generated.fill(0)
        }
    }

    override fun close() {
        if (!closed) {
            closed = true
            key.close()
            nonce.fill(0)
            keystreamBlock.fill(0)
        }
    }

    companion object {
        private const val BLOCK_SIZE: Int = 64
        private const val KEY_SIZE: Int = 32
        private const val NONCE_SIZE: Int = 12

        fun fromStreamKey(
            streamKey: SecretBytes,
            digestProvider: DigestProvider = platformDigestProvider(),
            cipher: StreamBlockCipher = platformStreamBlockCipher()
        ): ChaCha20InnerStream {
            val hash64 = streamKey.useBytes { keyBytes ->
                digestProvider.sha512(keyBytes)
            }
            try {
                val chaChaKey = SecretBytes.adopt(hash64.copyOfRange(0, KEY_SIZE))
                val nonce = hash64.copyOfRange(KEY_SIZE, KEY_SIZE + NONCE_SIZE)
                return ChaCha20InnerStream(chaChaKey, nonce, cipher)
            } finally {
                hash64.fill(0)
            }
        }
    }
}
