package com.skal.deadbolt.core.crypto.primitives

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import java.security.GeneralSecurityException
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.modes.AEADCipher as BcAeadCipher
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.modes.XChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter

private object AndroidAes256GcmCipher : AeadCipher {
    override val algorithm: AeadAlgorithm = AeadAlgorithm.AES_256_GCM

    override fun encrypt(
        key: SecretBytes,
        nonce: ByteArray,
        plaintext: ByteArray,
        associatedData: ByteArray
    ): ByteArray {
        validateKeyAndNonce(algorithm, key, nonce)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val spec = GCMParameterSpec(algorithm.tagSizeBytes * 8, nonce)
        return try {
            key.useBytes { keyBytes ->
                cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyBytes, "AES"), spec)
            }
            if (associatedData.isNotEmpty()) {
                cipher.updateAAD(associatedData)
            }
            cipher.doFinal(plaintext)
        } catch (e: GeneralSecurityException) {
            throw CryptoException("AES-256-GCM encryption failed", e)
        }
    }

    override fun decrypt(
        key: SecretBytes,
        nonce: ByteArray,
        ciphertextWithTag: ByteArray,
        associatedData: ByteArray
    ): ByteArray {
        validateKeyAndNonce(algorithm, key, nonce)
        if (ciphertextWithTag.size < algorithm.tagSizeBytes) {
            throw CryptoAuthenticationException("Ciphertext shorter than AES-GCM tag length.")
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val spec = GCMParameterSpec(algorithm.tagSizeBytes * 8, nonce)
        val output = ByteArray(ciphertextWithTag.size - algorithm.tagSizeBytes)
        return try {
            key.useBytes { keyBytes ->
                cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyBytes, "AES"), spec)
            }
            if (associatedData.isNotEmpty()) {
                cipher.updateAAD(associatedData)
            }
            val written = cipher.doFinal(ciphertextWithTag, 0, ciphertextWithTag.size, output, 0)
            if (written == output.size) {
                output
            } else {
                val trimmed = output.copyOf(written)
                output.fill(0)
                trimmed
            }
        } catch (e: AEADBadTagException) {
            output.fill(0)
            throw CryptoAuthenticationException("AES-256-GCM authentication tag mismatch.", e)
        } catch (e: GeneralSecurityException) {
            output.fill(0)
            throw CryptoAuthenticationException("AES-256-GCM decryption failed.", e)
        }
    }
}

private class BouncyCastleAeadCipher(
    override val algorithm: AeadAlgorithm,
    private val factory: () -> BcAeadCipher
) : AeadCipher {

    override fun encrypt(
        key: SecretBytes,
        nonce: ByteArray,
        plaintext: ByteArray,
        associatedData: ByteArray
    ): ByteArray {
        validateKeyAndNonce(algorithm, key, nonce)
        val cipher = factory()
        val output = ByteArray(plaintext.size + algorithm.tagSizeBytes)
        return try {
            key.useBytes { keyBytes ->
                val params = AEADParameters(
                    KeyParameter(keyBytes),
                    algorithm.tagSizeBytes * 8,
                    nonce,
                    associatedData
                )
                cipher.init(true, params)
            }
            var offset = 0
            if (plaintext.isNotEmpty()) {
                offset += cipher.processBytes(plaintext, 0, plaintext.size, output, 0)
            }
            offset += cipher.doFinal(output, offset)
            if (offset == output.size) {
                output
            } else {
                val trimmed = output.copyOf(offset)
                output.fill(0)
                trimmed
            }
        } catch (e: Exception) {
            output.fill(0)
            throw CryptoException("${algorithm.name} encryption failed", e)
        }
    }

    override fun decrypt(
        key: SecretBytes,
        nonce: ByteArray,
        ciphertextWithTag: ByteArray,
        associatedData: ByteArray
    ): ByteArray {
        validateKeyAndNonce(algorithm, key, nonce)
        if (ciphertextWithTag.size < algorithm.tagSizeBytes) {
            throw CryptoAuthenticationException("Ciphertext shorter than ${algorithm.name} tag length.")
        }
        val cipher = factory()
        val output = ByteArray(ciphertextWithTag.size - algorithm.tagSizeBytes)
        return try {
            key.useBytes { keyBytes ->
                val params = AEADParameters(
                    KeyParameter(keyBytes),
                    algorithm.tagSizeBytes * 8,
                    nonce,
                    associatedData
                )
                cipher.init(false, params)
            }
            var offset = cipher.processBytes(ciphertextWithTag, 0, ciphertextWithTag.size, output, 0)
            offset += cipher.doFinal(output, offset)
            if (offset == output.size) {
                output
            } else {
                val trimmed = output.copyOf(offset)
                output.fill(0)
                trimmed
            }
        } catch (e: InvalidCipherTextException) {
            output.fill(0)
            throw CryptoAuthenticationException("${algorithm.name} authentication tag mismatch.", e)
        } catch (e: Exception) {
            output.fill(0)
            throw CryptoAuthenticationException("${algorithm.name} decryption failed.", e)
        }
    }
}

private fun validateKeyAndNonce(algorithm: AeadAlgorithm, key: SecretBytes, nonce: ByteArray) {
    require(key.size == algorithm.keySizeBytes) {
        "${algorithm.name} requires a ${algorithm.keySizeBytes}-byte key, got ${key.size}"
    }
    require(nonce.size == algorithm.nonceSizeBytes) {
        "${algorithm.name} requires a ${algorithm.nonceSizeBytes}-byte nonce, got ${nonce.size}"
    }
}

private val androidXChaCha20Poly1305: AeadCipher =
    BouncyCastleAeadCipher(AeadAlgorithm.XCHACHA20_POLY1305) { XChaCha20Poly1305() }

private val androidChaCha20Poly1305: AeadCipher =
    BouncyCastleAeadCipher(AeadAlgorithm.CHACHA20_POLY1305) { ChaCha20Poly1305() }

actual fun platformAeadCipher(algorithm: AeadAlgorithm): AeadCipher = when (algorithm) {
    AeadAlgorithm.AES_256_GCM -> AndroidAes256GcmCipher
    AeadAlgorithm.XCHACHA20_POLY1305 -> androidXChaCha20Poly1305
    AeadAlgorithm.CHACHA20_POLY1305 -> androidChaCha20Poly1305
}
