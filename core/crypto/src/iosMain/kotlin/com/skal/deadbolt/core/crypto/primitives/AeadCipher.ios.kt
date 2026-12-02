package com.skal.deadbolt.core.crypto.primitives

import com.skal.deadbolt.core.crypto.IosCryptoBridge
import com.skal.deadbolt.core.crypto.memory.SecretBytes

private class IosBridgedAeadCipher(
    override val algorithm: AeadAlgorithm
) : AeadCipher {

    override fun encrypt(
        key: SecretBytes,
        nonce: ByteArray,
        plaintext: ByteArray,
        associatedData: ByteArray
    ): ByteArray {
        require(key.size == algorithm.keySizeBytes) {
            "${algorithm.name} requires a ${algorithm.keySizeBytes}-byte key, got ${key.size}"
        }
        require(nonce.size == algorithm.nonceSizeBytes) {
            "${algorithm.name} requires a ${algorithm.nonceSizeBytes}-byte nonce, got ${nonce.size}"
        }
        return resolveDelegate().encrypt(key, nonce, plaintext, associatedData)
    }

    override fun decrypt(
        key: SecretBytes,
        nonce: ByteArray,
        ciphertextWithTag: ByteArray,
        associatedData: ByteArray
    ): ByteArray {
        require(key.size == algorithm.keySizeBytes) {
            "${algorithm.name} requires a ${algorithm.keySizeBytes}-byte key, got ${key.size}"
        }
        require(nonce.size == algorithm.nonceSizeBytes) {
            "${algorithm.name} requires a ${algorithm.nonceSizeBytes}-byte nonce, got ${nonce.size}"
        }
        if (ciphertextWithTag.size < algorithm.tagSizeBytes) {
            throw CryptoAuthenticationException("Ciphertext shorter than ${algorithm.name} tag length.")
        }
        return resolveDelegate().decrypt(key, nonce, ciphertextWithTag, associatedData)
    }

    private fun resolveDelegate(): AeadCipher {
        val factory = IosCryptoBridge.aeadCipherFactory
            ?: throw UnsupportedOperationException(
                "iOS AEAD cipher bridge for ${algorithm.name} is not registered. Register an Apple " +
                    "CryptoKit / vetted native AEAD bridge on IosCryptoBridge.aeadCipherFactory at iOS app startup."
            )
        return factory(algorithm)
    }
}

actual fun platformAeadCipher(algorithm: AeadAlgorithm): AeadCipher = IosBridgedAeadCipher(algorithm)
