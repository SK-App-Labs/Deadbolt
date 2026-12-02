package com.skal.deadbolt.core.crypto.primitives

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.engines.ChaCha7539Engine
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.ParametersWithIV

private object AndroidStreamBlockCipher : StreamBlockCipher {

    private const val AES_256_KEY_BYTES = 32
    private const val AES_CBC_IV_BYTES = 16
    private const val AES_BLOCK_BYTES = 16
    private const val CHACHA20_KEY_BYTES = 32
    private const val CHACHA20_NONCE_BYTES = 12
    private const val CHACHA20_BLOCK_BYTES = 64L

    override fun encryptAes256Cbc(
        key: SecretBytes,
        iv: ByteArray,
        plaintext: ByteArray
    ): ByteArray {
        require(key.size == AES_256_KEY_BYTES) {
            "AES-256-CBC requires a 32-byte key, got ${key.size}"
        }
        require(iv.size == AES_CBC_IV_BYTES) {
            "AES-256-CBC requires a 16-byte IV, got ${iv.size}"
        }
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        return try {
            key.useBytes { keyBytes ->
                cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyBytes, "AES"), IvParameterSpec(iv))
            }
            cipher.doFinal(plaintext)
        } catch (e: GeneralSecurityException) {
            throw CryptoException("AES-256-CBC encryption failed", e)
        }
    }

    override fun decryptAes256Cbc(
        key: SecretBytes,
        iv: ByteArray,
        ciphertext: ByteArray
    ): ByteArray {
        require(key.size == AES_256_KEY_BYTES) {
            "AES-256-CBC requires a 32-byte key, got ${key.size}"
        }
        require(iv.size == AES_CBC_IV_BYTES) {
            "AES-256-CBC requires a 16-byte IV, got ${iv.size}"
        }
        if (ciphertext.isEmpty() || ciphertext.size % AES_BLOCK_BYTES != 0) {
            throw CryptoAuthenticationException("Invalid AES-256-CBC ciphertext block length.")
        }
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        val output = ByteArray(ciphertext.size)
        return try {
            key.useBytes { keyBytes ->
                cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyBytes, "AES"), IvParameterSpec(iv))
            }
            val written = cipher.doFinal(ciphertext, 0, ciphertext.size, output, 0)
            val result = output.copyOf(written)
            output.fill(0)
            result
        } catch (e: GeneralSecurityException) {
            output.fill(0)
            throw CryptoAuthenticationException("AES-256-CBC decryption or PKCS#7 unpadding failed.", e)
        }
    }

    override fun xorChaCha20(
        key: SecretBytes,
        nonce: ByteArray,
        input: ByteArray,
        initialCounter: Int
    ): ByteArray {
        require(key.size == CHACHA20_KEY_BYTES) {
            "ChaCha20 requires a 32-byte key, got ${key.size}"
        }
        require(nonce.size == CHACHA20_NONCE_BYTES) {
            "ChaCha20 (RFC 7539/8439) requires a 12-byte nonce, got ${nonce.size}"
        }
        require(initialCounter >= 0) {
            "ChaCha20 initialCounter must be non-negative, got $initialCounter"
        }
        if (input.isEmpty()) return ByteArray(0)

        val engine = ChaCha7539Engine()
        val output = ByteArray(input.size)
        return try {
            key.useBytes { keyBytes ->
                engine.init(true, ParametersWithIV(KeyParameter(keyBytes), nonce))
            }
            if (initialCounter > 0) {
                engine.skip(initialCounter.toLong() * CHACHA20_BLOCK_BYTES)
            }
            engine.processBytes(input, 0, input.size, output, 0)
            output
        } catch (e: Exception) {
            output.fill(0)
            throw CryptoException("ChaCha20 stream operation failed", e)
        }
    }

    override fun encryptChaCha20Poly1305(
        key: SecretBytes,
        nonce: ByteArray,
        plaintext: ByteArray,
        associatedData: ByteArray
    ): ByteArray = platformAeadCipher(AeadAlgorithm.CHACHA20_POLY1305)
        .encrypt(key, nonce, plaintext, associatedData)

    override fun decryptChaCha20Poly1305(
        key: SecretBytes,
        nonce: ByteArray,
        ciphertextWithTag: ByteArray,
        associatedData: ByteArray
    ): ByteArray = platformAeadCipher(AeadAlgorithm.CHACHA20_POLY1305)
        .decrypt(key, nonce, ciphertextWithTag, associatedData)
}

actual fun platformStreamBlockCipher(): StreamBlockCipher = AndroidStreamBlockCipher
