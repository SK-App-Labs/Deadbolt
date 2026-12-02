package com.skal.deadbolt.core.crypto.primitives

import com.skal.deadbolt.core.crypto.memory.SecretBytes

/**
 * Low-level symmetric cipher primitives exposed specifically for KDBX 4.1 outer/inner
 * stream and block encryption so `:core:vault` never imports platform crypto APIs directly.
 */
interface StreamBlockCipher {

    /**
     * Encrypts [plaintext] using AES-256-CBC with PKCS#7 padding.
     * Requires a 32-byte [key] and 16-byte [iv].
     */
    fun encryptAes256Cbc(
        key: SecretBytes,
        iv: ByteArray,
        plaintext: ByteArray
    ): ByteArray

    /**
     * Decrypts [ciphertext] using AES-256-CBC with PKCS#7 unpadding.
     * Requires a 32-byte [key] and 16-byte [iv].
     * @throws CryptoAuthenticationException if ciphertext length or PKCS#7 padding is invalid.
     */
    fun decryptAes256Cbc(
        key: SecretBytes,
        iv: ByteArray,
        ciphertext: ByteArray
    ): ByteArray

    /**
     * Applies RFC 7539 / RFC 8439 ChaCha20 keystream XOR to [input].
     * Requires a 32-byte [key], 12-byte [nonce], and non-negative [initialCounter] (defaults to `0` for KDBX 4.1).
     */
    fun xorChaCha20(
        key: SecretBytes,
        nonce: ByteArray,
        input: ByteArray,
        initialCounter: Int = 0
    ): ByteArray

    /**
     * Encrypts [plaintext] using RFC 8439 ChaCha20-Poly1305 (32-byte key, 12-byte nonce).
     * Returns `ciphertext || 16-byte Poly1305 tag`.
     */
    fun encryptChaCha20Poly1305(
        key: SecretBytes,
        nonce: ByteArray,
        plaintext: ByteArray,
        associatedData: ByteArray = ByteArray(0)
    ): ByteArray

    /**
     * Decrypts [ciphertextWithTag] using RFC 8439 ChaCha20-Poly1305 (32-byte key, 12-byte nonce).
     * @throws CryptoAuthenticationException on authentication failure.
     */
    fun decryptChaCha20Poly1305(
        key: SecretBytes,
        nonce: ByteArray,
        ciphertextWithTag: ByteArray,
        associatedData: ByteArray = ByteArray(0)
    ): ByteArray
}

expect fun platformStreamBlockCipher(): StreamBlockCipher
