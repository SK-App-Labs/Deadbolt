package com.skal.deadbolt.core.crypto.primitives

import com.skal.deadbolt.core.crypto.memory.SecretBytes

enum class AeadAlgorithm(
    val id: Byte,
    val keySizeBytes: Int,
    val nonceSizeBytes: Int,
    val tagSizeBytes: Int
) {
    AES_256_GCM(id = 1, keySizeBytes = 32, nonceSizeBytes = 12, tagSizeBytes = 16),
    XCHACHA20_POLY1305(id = 2, keySizeBytes = 32, nonceSizeBytes = 24, tagSizeBytes = 16),
    CHACHA20_POLY1305(id = 3, keySizeBytes = 32, nonceSizeBytes = 12, tagSizeBytes = 16);

    companion object {
        fun fromId(id: Byte): AeadAlgorithm =
            entries.firstOrNull { it.id == id }
                ?: throw IllegalArgumentException("Unsupported AeadAlgorithm id: $id")
    }
}

/**
 * Authenticated Encryption with Associated Data (AEAD).
 *
 * Output format is always `ciphertext || 16-byte authentication tag`.
 */
interface AeadCipher {
    val algorithm: AeadAlgorithm

    fun encrypt(
        key: SecretBytes,
        nonce: ByteArray,
        plaintext: ByteArray,
        associatedData: ByteArray = ByteArray(0)
    ): ByteArray

    /**
     * Decrypts and verifies [ciphertextWithTag] bound to [associatedData].
     *
     * @throws CryptoAuthenticationException on any tag, AAD, nonce, key, or ciphertext mismatch.
     * Intermediate buffers are wiped before throwing.
     */
    fun decrypt(
        key: SecretBytes,
        nonce: ByteArray,
        ciphertextWithTag: ByteArray,
        associatedData: ByteArray = ByteArray(0)
    ): ByteArray
}

expect fun platformAeadCipher(algorithm: AeadAlgorithm): AeadCipher
