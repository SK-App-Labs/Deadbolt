package com.skal.deadbolt.core.vault.codec

/**
 * Zero-dependency platform GZip codec with strict zip-bomb protection.
 */
expect object GzipCodec {
    /**
     * Compresses [input] into a standard RFC 1952 GZip stream.
     */
    fun gzip(input: ByteArray): ByteArray

    /**
     * Decompresses an RFC 1952 GZip [input] stream, aborting immediately with
     * [com.skal.deadbolt.core.vault.VaultCorruptionException] if the decompressed output
     * exceeds [maxDecompressedBytes] or if the stream is malformed.
     */
    fun gunzip(
        input: ByteArray,
        maxDecompressedBytes: Int = DEFAULT_MAX_DECOMPRESSED_BYTES
    ): ByteArray
}

const val DEFAULT_MAX_DECOMPRESSED_BYTES: Int = 64 * 1024 * 1024 // 64 MiB
