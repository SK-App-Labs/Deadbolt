package com.skal.deadbolt.core.crypto.envelope

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.primitives.AeadAlgorithm
import com.skal.deadbolt.core.crypto.primitives.AeadCipher
import com.skal.deadbolt.core.crypto.primitives.Argon2Kdf
import com.skal.deadbolt.core.crypto.primitives.Argon2Params
import com.skal.deadbolt.core.crypto.primitives.CryptoAuthenticationException
import com.skal.deadbolt.core.crypto.primitives.platformAeadCipher
import com.skal.deadbolt.core.crypto.primitives.platformArgon2Kdf
import com.skal.deadbolt.core.crypto.random.SecureRandomProvider
import com.skal.deadbolt.core.crypto.random.platformSecureRandom

/**
 * Manages Envelope Encryption for vault Data Encryption Keys (DEKs):
 * - Generates random 256-bit DEKs via the OS CSPRNG.
 * - Derives a 256-bit KEK using Argon2id from the composite key seed.
 * - Wraps the DEK with AES-256-GCM (default) or XChaCha20-Poly1305, binding the canonical
 *   binary [EnvelopeHeader] as AEAD Associated Authenticated Data (AAD).
 * - Guarantees immediate wiping of KEKs and intermediate DEKs inside `use` / `finally` blocks.
 */
class KeyEnvelopeManager(
    private val random: SecureRandomProvider = platformSecureRandom(),
    private val argon2Kdf: Argon2Kdf = platformArgon2Kdf(),
    private val cipherFactory: (AeadAlgorithm) -> AeadCipher = ::platformAeadCipher
) {

    /**
     * Generates a fresh random 256-bit Data Encryption Key (DEK).
     */
    fun generateDek(): SecretBytes = random.nextSecretBytes(DEK_SIZE_BYTES)

    /**
     * Wraps [dek] under a KEK derived from [compositeSeed] using fresh random salt and nonce.
     */
    fun wrapDek(
        dek: SecretBytes,
        compositeSeed: SecretBytes,
        params: Argon2Params = Argon2Params.DEFAULT_MOBILE,
        algorithm: AeadAlgorithm = AeadAlgorithm.AES_256_GCM
    ): WrappedDekEnvelope {
        require(dek.size == DEK_SIZE_BYTES) {
            "DEK must be $DEK_SIZE_BYTES bytes, got ${dek.size}"
        }
        require(compositeSeed.size == MasterKeyComposer.COMPOSITE_SEED_SIZE_BYTES) {
            "Composite seed must be ${MasterKeyComposer.COMPOSITE_SEED_SIZE_BYTES} bytes, got ${compositeSeed.size}"
        }
        require(params.outputLengthBytes == algorithm.keySizeBytes) {
            "Argon2 outputLengthBytes must equal ${algorithm.keySizeBytes}, got ${params.outputLengthBytes}"
        }

        val salt = random.nextBytes(EnvelopeHeader.SALT_SIZE_BYTES)
        val nonce = random.nextBytes(algorithm.nonceSizeBytes)
        val header = EnvelopeHeader(
            version = EnvelopeHeader.FORMAT_VERSION,
            algorithm = algorithm,
            argon2Params = params,
            salt = salt,
            nonce = nonce
        )
        val aad = header.toBytes()
        val cipher = cipherFactory(algorithm)

        return argon2Kdf.deriveKey(compositeSeed, salt, params).use { kek ->
            dek.useBytes { dekBytes ->
                val encryptedDekWithTag = cipher.encrypt(
                    key = kek,
                    nonce = nonce,
                    plaintext = dekBytes,
                    associatedData = aad
                )
                WrappedDekEnvelope(header, encryptedDekWithTag)
            }
        }
    }

    /**
     * Unwraps the 256-bit DEK from [envelope] using [compositeSeed].
     *
     * @throws CryptoAuthenticationException if the password/secret key is wrong or if any byte of
     * the envelope header (AAD) or ciphertext/tag was tampered with.
     */
    fun unwrapDek(
        envelope: WrappedDekEnvelope,
        compositeSeed: SecretBytes
    ): SecretBytes {
        require(compositeSeed.size == MasterKeyComposer.COMPOSITE_SEED_SIZE_BYTES) {
            "Composite seed must be ${MasterKeyComposer.COMPOSITE_SEED_SIZE_BYTES} bytes, got ${compositeSeed.size}"
        }

        val header = envelope.header
        val aad = header.toBytes()
        val cipher = cipherFactory(header.algorithm)

        return argon2Kdf.deriveKey(compositeSeed, header.salt, header.argon2Params).use { kek ->
            val decrypted = cipher.decrypt(
                key = kek,
                nonce = header.nonce,
                ciphertextWithTag = envelope.encryptedDekWithTag,
                associatedData = aad
            )
            if (decrypted.size != DEK_SIZE_BYTES) {
                decrypted.fill(0)
                throw CryptoAuthenticationException("Unwrapped DEK has unexpected length.")
            }
            SecretBytes.adopt(decrypted)
        }
    }

    /**
     * Verifies [oldCompositeSeed], unwraps the existing DEK, generates a fresh salt + nonce,
     * re-wraps the identical DEK under [newCompositeSeed] and [newParams], and wipes all
     * intermediate DEK and KEK buffers before returning.
     */
    fun rewrapDek(
        existingEnvelope: WrappedDekEnvelope,
        oldCompositeSeed: SecretBytes,
        newCompositeSeed: SecretBytes,
        newParams: Argon2Params = Argon2Params.DEFAULT_MOBILE,
        newAlgorithm: AeadAlgorithm = existingEnvelope.header.algorithm
    ): WrappedDekEnvelope {
        return unwrapDek(existingEnvelope, oldCompositeSeed).use { dek ->
            wrapDek(
                dek = dek,
                compositeSeed = newCompositeSeed,
                params = newParams,
                algorithm = newAlgorithm
            )
        }
    }

    companion object {
        const val DEK_SIZE_BYTES: Int = WrappedDekEnvelope.DEK_SIZE_BYTES
    }
}
