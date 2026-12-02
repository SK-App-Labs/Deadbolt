package com.skal.deadbolt.core.crypto

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.primitives.AeadAlgorithm
import com.skal.deadbolt.core.crypto.primitives.CryptoAuthenticationException
import com.skal.deadbolt.core.crypto.primitives.platformAeadCipher
import com.skal.deadbolt.core.crypto.random.platformSecureRandom
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith

class AeadTamperResistanceTest {

    private val random = platformSecureRandom()

    @Test
    fun aes256GcmRejectsAnySingleBitTamper() {
        assertAeadTamperResistance(AeadAlgorithm.AES_256_GCM)
    }

    @Test
    fun xChaCha20Poly1305RejectsAnySingleBitTamper() {
        assertAeadTamperResistance(AeadAlgorithm.XCHACHA20_POLY1305)
    }

    @Test
    fun chaCha20Poly1305RejectsAnySingleBitTamper() {
        assertAeadTamperResistance(AeadAlgorithm.CHACHA20_POLY1305)
    }

    private fun assertAeadTamperResistance(algorithm: AeadAlgorithm) {
        val cipher = platformAeadCipher(algorithm)
        val nonce = random.nextBytes(algorithm.nonceSizeBytes)
        val plaintext = "deadbolt-secret-vault-payload-test".encodeToByteArray()
        val aad = "deadbolt-header-aad-v1".encodeToByteArray()

        random.nextSecretBytes(algorithm.keySizeBytes).use { key ->
            val sealed = cipher.encrypt(key, nonce, plaintext, aad)
            assertContentEquals(plaintext, cipher.decrypt(key, nonce, sealed, aad))

            // 1. Flip a bit in ciphertext body
            val badCiphertext = sealed.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
            assertFailsWith<CryptoAuthenticationException> {
                cipher.decrypt(key, nonce, badCiphertext, aad)
            }

            // 2. Flip a bit in 16-byte authentication tag
            val badTag = sealed.copyOf().also {
                it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0x80).toByte()
            }
            assertFailsWith<CryptoAuthenticationException> {
                cipher.decrypt(key, nonce, badTag, aad)
            }

            // 3. Flip a bit in nonce
            val badNonce = nonce.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
            assertFailsWith<CryptoAuthenticationException> {
                cipher.decrypt(key, badNonce, sealed, aad)
            }

            // 4. Flip a bit in AAD
            val badAad = aad.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
            assertFailsWith<CryptoAuthenticationException> {
                cipher.decrypt(key, nonce, sealed, badAad)
            }

            // 5. Truncated ciphertext shorter than tag size
            assertFailsWith<CryptoAuthenticationException> {
                cipher.decrypt(key, nonce, ByteArray(algorithm.tagSizeBytes - 1), aad)
            }

            // 6. Wrong key
            val wrongKeyRaw = key.copyBytes().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
            SecretBytes.adopt(wrongKeyRaw).use { wrongKey ->
                assertFailsWith<CryptoAuthenticationException> {
                    cipher.decrypt(wrongKey, nonce, sealed, aad)
                }
            }
        }
    }
}
