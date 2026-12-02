package com.skal.deadbolt.core.vault.kdbx

import com.skal.deadbolt.core.crypto.memory.ConstantTime
import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.primitives.DigestProvider
import com.skal.deadbolt.core.crypto.primitives.platformDigestProvider
import com.skal.deadbolt.core.vault.VaultCorruptionException
import com.skal.deadbolt.core.vault.codec.LittleEndianReader
import com.skal.deadbolt.core.vault.codec.LittleEndianWriter
import com.skal.deadbolt.core.vault.codec.toLittleEndianBytes

/**
 * KDBX 4 Encrypt-then-MAC `HmacBlockStream` codec and key schedule helpers.
 */
object HmacBlockStream {

    private const val HMAC_SIZE_BYTES: Int = 32
    private const val MAX_BLOCK_SIZE_BYTES: Int = 16 * 1024 * 1024 // 16 MiB safety cap per block
    private val HMAC_DOMAIN_SUFFIX = byteArrayOf(0x01)

    /**
     * Derives the 64-byte root HMAC key: `SHA-512(masterSeed || transformedKey || 0x01)`.
     */
    fun deriveRootHmacKey64(
        masterSeed: ByteArray,
        transformedKey: SecretBytes,
        digestProvider: DigestProvider = platformDigestProvider()
    ): SecretBytes = transformedKey.useBytes { tk ->
        SecretBytes.adopt(digestProvider.sha512(masterSeed, tk, HMAC_DOMAIN_SUFFIX))
    }

    /**
     * Derives the 64-byte per-block (or `ULong.MAX_VALUE` for header) HMAC key:
     * `SHA-512(blockIndex_LE_8B || rootHmacKey64)`.
     */
    fun deriveBlockHmacKey64(
        rootHmacKey64: SecretBytes,
        blockIndex: ULong,
        digestProvider: DigestProvider = platformDigestProvider()
    ): SecretBytes = rootHmacKey64.useBytes { rootKey ->
        SecretBytes.adopt(digestProvider.sha512(blockIndex.toLittleEndianBytes(), rootKey))
    }

    fun computeHeaderHmac(
        headerBytes: ByteArray,
        rootHmacKey64: SecretBytes,
        digestProvider: DigestProvider = platformDigestProvider()
    ): ByteArray = deriveBlockHmacKey64(rootHmacKey64, ULong.MAX_VALUE, digestProvider).use { hdrKey ->
        digestProvider.hmacSha256(hdrKey, headerBytes)
    }

    fun encode(
        ciphertext: ByteArray,
        rootHmacKey64: SecretBytes,
        blockSize: Int = KdbxConstants.DEFAULT_HMAC_BLOCK_SIZE,
        digestProvider: DigestProvider = platformDigestProvider()
    ): ByteArray {
        require(blockSize > 0) { "HMAC block size must be positive, got $blockSize" }
        val writer = LittleEndianWriter(ciphertext.size + 128)
        try {
            var offset = 0
            var blockIdx = 0UL
            while (offset < ciphertext.size) {
                val len = minOf(blockSize, ciphertext.size - offset)
                val slice = ciphertext.copyOfRange(offset, offset + len)
                writeAuthenticatedBlock(writer, blockIdx, slice, rootHmacKey64, digestProvider)
                offset += len
                blockIdx++
            }
            // Final terminating zero-length authenticated block
            writeAuthenticatedBlock(writer, blockIdx, ByteArray(0), rootHmacKey64, digestProvider)
            return writer.toByteArray()
        } finally {
            writer.close()
        }
    }

    fun decodeAndVerify(
        streamBytes: ByteArray,
        rootHmacKey64: SecretBytes,
        digestProvider: DigestProvider = platformDigestProvider()
    ): ByteArray {
        if (streamBytes.isEmpty()) {
            throw VaultCorruptionException("Missing KDBX 4 HMAC block stream payload.")
        }
        val reader = LittleEndianReader(streamBytes)
        val out = LittleEndianWriter(streamBytes.size)
        var blockIdx = 0UL
        var sawTerminator = false

        try {
            while (reader.remaining > 0) {
                if (reader.remaining < HMAC_SIZE_BYTES + 4) {
                    throw VaultCorruptionException("Truncated HMAC block header at block $blockIdx.")
                }
                val expectedHmac = reader.readBytes(HMAC_SIZE_BYTES)
                val sizeBytes = reader.readBytes(4)
                val blockSize = (sizeBytes[0].toInt() and 0xFF) or
                    ((sizeBytes[1].toInt() and 0xFF) shl 8) or
                    ((sizeBytes[2].toInt() and 0xFF) shl 16) or
                    ((sizeBytes[3].toInt() and 0xFF) shl 24)

                if (blockSize < 0 || blockSize > MAX_BLOCK_SIZE_BYTES || blockSize > reader.remaining) {
                    throw VaultCorruptionException("Invalid HMAC block size $blockSize at block $blockIdx.")
                }

                val blockData = if (blockSize == 0) ByteArray(0) else reader.readBytes(blockSize)
                val actualHmac = deriveBlockHmacKey64(rootHmacKey64, blockIdx, digestProvider).use { blockKey ->
                    digestProvider.hmacSha256(
                        blockKey,
                        blockIdx.toLittleEndianBytes(),
                        sizeBytes,
                        blockData
                    )
                }

                if (!ConstantTime.constantTimeEquals(expectedHmac, actualHmac)) {
                    throw VaultCorruptionException("HMAC verification failed at payload block $blockIdx.")
                }

                if (blockSize == 0) {
                    sawTerminator = true
                    break
                }
                out.writeBytes(blockData)
                blockIdx++
            }

            if (!sawTerminator) {
                throw VaultCorruptionException("Missing terminating zero-length HMAC block.")
            }
            if (reader.remaining != 0) {
                throw VaultCorruptionException("Unexpected trailing bytes after HMAC block stream.")
            }
            return out.toByteArray()
        } finally {
            out.close()
        }
    }

    private fun writeAuthenticatedBlock(
        writer: LittleEndianWriter,
        blockIdx: ULong,
        blockData: ByteArray,
        rootHmacKey64: SecretBytes,
        digestProvider: DigestProvider
    ) {
        val idxLe = blockIdx.toLittleEndianBytes()
        val lenLe = blockData.size.toLittleEndianBytes()
        val hmac = deriveBlockHmacKey64(rootHmacKey64, blockIdx, digestProvider).use { blockKey ->
            digestProvider.hmacSha256(blockKey, idxLe, lenLe, blockData)
        }
        writer.writeBytes(hmac)
        writer.writeBytes(lenLe)
        writer.writeBytes(blockData)
    }
}
